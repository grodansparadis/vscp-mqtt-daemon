// vscpd.cpp : Defines the class behaviour for the application.
//
// This file is part of the VSCP (https://www.vscp.org)
//
// The MIT License (MIT)
//
// Copyright (C) 2000-2026 Ake Hedman, contributors, the VSCP project
// <info@vscp.org>
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//

// mqttvscpd: the VSCP MQTT daemon. main() reads the command line, forks
// into the background (unless -s), sets up signals and logging, and runs
// the control object, which loads the drivers, connects to MQTT brokers
// (or runs the built-in broker) and moves VSCP events between them.
//
// Signals: SIGINT, SIGTERM, SIGQUIT and SIGABRT stop the daemon; SIGHUP
// reloads the users and access rules; SIGPIPE is ignored.
//
#ifdef WIN32
// For getopt
#define __GNU_LIBRARY__
#include <pch.h>
#endif

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#ifdef WIN32
#include <direct.h>
#endif

#ifndef WIN32
#ifdef __linux__
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/sockios.h>
#endif
#include <net/if.h>
#include <net/if_arp.h>
#include <netdb.h>
#include <sys/ioctl.h>
#include <sys/msg.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#else

#endif

#include "canal-macro.h"
#include "mqttvscpd.h"
#include "controlobject.h"
#include <crc.h>
#include <version.h>
#include <vscphelper.h>

#include <deque>
#include <string>

#include <spdlog/async.h>
#include <spdlog/sinks/basic_file_sink.h>
#include <spdlog/sinks/rotating_file_sink.h>
#include <spdlog/sinks/stdout_color_sinks.h>
#include <spdlog/spdlog.h>

// #define DEBUG

#if defined(WIN32) && defined(_MSC_VER)
char *optarg = nullptr;
#endif

// Globals for the daemon
// Set by the signal handlers: 1 when the daemon is asked to stop for good
volatile sig_atomic_t gbStopDaemon = 0;
bool gbDontRunAsDaemon = false;

// The default random encryption key
uint8_t __vscp_key[32] = { 0x2d, 0xbb, 0x07, 0x9a, 0x38, 0x98, 0x5a, 0xf0, 0x0e, 0xbe, 0xef,
                           0xe2, 0x2f, 0x9f, 0xfa, 0x0e, 0x7f, 0x72, 0xdf, 0x06, 0xeb, 0xe4,
                           0x45, 0x63, 0xed, 0xf4, 0xa1, 0x07, 0x3c, 0xab, 0xc7, 0xd4 };

// Control object
CControlObject *gpobj;

#ifndef WIN32
// The pid file, written when the daemon forks into the background. Its own
// name: vscp-tcpip-daemon (vscpd) uses /var/run/vscpd.pid, and the two may
// run on the same machine.
static const char *const PID_FILE = "/var/run/mqttvscpd.pid";
// True once this process wrote the pid file, so only then is it removed
static bool gbPidFileWritten = false;

// Remove the pid file if this process wrote it
static void
removePidFile(void)
{
  if (gbPidFileWritten) {
    unlink(PID_FILE);
    gbPidFileWritten = false;
  }
}
#endif

// Forward declarations
void
copyleft(void);
void
help(char *szPrgname);

/*!
  Create all missing directories in path, as mkdir -p (mode 0755).
  @return false if a directory could not be created
*/
static bool
createDirectoryRecursive(const std::string &path)
{
  std::string sub;
  size_t pos = 0;

  if (path.empty()) {
    return false;
  }

  while (pos != std::string::npos) {
    pos = path.find('/', pos + 1);
    sub = (pos == std::string::npos) ? path : path.substr(0, pos);
    if (sub.empty() || sub == "/") {
      continue;
    }
    struct stat st;
    if (0 != stat(sub.c_str(), &st)) {
#ifdef WIN32
      if (0 != _mkdir(sub.c_str()) && EEXIST != errno) {
#else
      if (0 != mkdir(sub.c_str(), 0755) && EEXIST != errno) {
#endif
        return false;
      }
    }
  }

  return true;
}

///////////////////////////////////////////////////////////////////////////////
// Signal handlers
//
// Only async-signal-safe work is done here: a fixed message is written with
// write(2) (fprintf and strerror are not safe in a signal handler and can
// deadlock if the signal arrives while another thread holds the stdio lock),
// and atomic flags are set. The main loop does the actual work. The handlers
// are installed before the control object exists, so it may be null.
//

#ifndef WIN32
static void
signalMessage(const char *msg, size_t len)
{
  ssize_t rv = ::write(STDERR_FILENO, msg, len);
  (void) rv; // Nothing can be done about a failed write here
}
#endif

/// SIGINT, SIGTERM, SIGQUIT, SIGABRT: stop the daemon
void
_sighandlerStop(int /*sig*/)
{
#ifndef WIN32
  static const char msg[] = "mqttvscpd: signal received, stopping.\n";
  signalMessage(msg, sizeof(msg) - 1);
#endif
  gbStopDaemon = 1;
  if (nullptr != gpobj) {
    gpobj->m_bQuit = true;
  }
}

/// SIGHUP: reload the users and access rules
void
_sighandlerReload(int /*sig*/)
{
  // Only an atomic flag here: the main loop does the reload
  if (gpobj) {
    gpobj->m_bReload = true;
  }
}

/// Stop with the intent to restart. Not installed for any signal at
/// present, and main() does not restart.
void
_sighandlerRestart(int /*sig*/)
{
#ifndef WIN32
  static const char msg[] = "mqttvscpd: signal received, restart.\n";
  signalMessage(msg, sizeof(msg) - 1);
#endif
  gbStopDaemon = 0;
  if (nullptr != gpobj) {
    gpobj->m_bQuit = true;
  }
}

#ifndef WIN32
/*!
  Fork into the background and start a new session (not with -s). The
  standard streams go to /dev/null and the umask is 077.
  @param sid Receives the session id (0 with -s)
  @return false if the fork or setsid failed
*/
static bool
daemonize(pid_t *sid)
{
  pid_t pid;

  if (gbDontRunAsDaemon) {
    if (sid != NULL) {
      *sid = 0;
    }
    return true;
  }

  if (0 > (pid = fork())) {
    return false;
  }
  else if (0 != pid) {
    exit(0);
  }

  if (sid == NULL) {
    return false;
  }

  *sid = setsid();
  if (*sid < 0) {
    return false;
  }

  umask(077);

  close(STDIN_FILENO);
  close(STDOUT_FILENO);
  close(STDERR_FILENO);

  int devNull = open("/dev/null", O_RDWR);
  if (devNull >= 0) {
    dup2(devNull, STDIN_FILENO);
    dup2(devNull, STDOUT_FILENO);
    dup2(devNull, STDERR_FILENO);
    close(devNull);
  }

  return true;
}

/// Write the process id to path
static bool
writePidFile(const char *path, pid_t sid)
{
  FILE *pFile = fopen(path, "w");
  if (NULL == pFile) {
    return false;
  }

  fprintf(pFile, "%u\n", static_cast<unsigned int>(sid));
  fclose(pFile);
  return true;
}

/// Install the signal handlers (see the top of the file)
static void
setupSignalHandlers()
{
  struct sigaction my_action;
  memset(&my_action, 0, sizeof(my_action));
  sigemptyset(&my_action.sa_mask);

  // Ignore SIGPIPE
  my_action.sa_handler = SIG_IGN;
  my_action.sa_flags   = SA_RESTART;
  sigaction(SIGPIPE, &my_action, NULL);

  // Redirect SIGQUIT
  my_action.sa_handler = _sighandlerStop;
  my_action.sa_flags   = SA_RESTART;
  sigaction(SIGQUIT, &my_action, NULL);

  // Redirect SIGABRT
  my_action.sa_handler = _sighandlerStop;
  my_action.sa_flags   = SA_RESTART;
  sigaction(SIGABRT, &my_action, NULL);

  // Redirect SIGINT
  my_action.sa_handler = _sighandlerStop;
  my_action.sa_flags   = SA_RESTART;
  sigaction(SIGINT, &my_action, NULL);

  // Redirect SIGTERM
  my_action.sa_handler = _sighandlerStop;
  my_action.sa_flags   = SA_RESTART;
  sigaction(SIGTERM, &my_action, NULL);

  // SIGHUP: reload the users and access rules (systemctl reload mqttvscpd)
  my_action.sa_handler = _sighandlerReload;
  my_action.sa_flags   = SA_RESTART;
  sigaction(SIGHUP, &my_action, NULL);
}
#endif // !WIN32

/////////////////////////////////////////////////////////////////////////////
// The one and only app. object
//

/*!
  Options: -s do not fork, -c configuration file, -r root folder, -k the
  32 byte encryption key in hex, -d debug flags (logged only), -g print
  the license, -v print the version, -h help.
  @return EXIT_SUCCESS after an orderly stop
*/
int
main(int argc, char **argv)
{
  int opt = 0;
  std::string rootFolder; // Folder where VSCP files & folders will be located
  std::string strcfgfile; // Points to XML configuration file
  pid_t sid = 0;


  // Init pool
  spdlog::init_thread_pool(8192, 1);

  // Flush log every five seconds
  spdlog::flush_every(std::chrono::seconds(5));

  auto console = spdlog::stdout_color_mt("console");
  // Start out with level=info. Config may change this
  console->set_level(spdlog::level::trace);
  console->set_pattern("[mqttvscpd: %c] [%^%l%$] %v");
  spdlog::set_default_logger(console);

  // Ignore return value from defunct processes id
#ifndef WIN32
  signal(SIGCHLD, SIG_IGN);
#endif
  crcInit();

#ifdef WIN32
  rootFolder = VSCPD_DEFAULT_ROOT_FOLDER;
  strcfgfile = VSCPD_DEFAULT_CONFIG_FILE;
#else
  rootFolder = VSCPD_DEFAULT_ROOT_FOLDER;
  strcfgfile = VSCPD_DEFAULT_CONFIG_FILE;
#endif
  

  gbStopDaemon = 0;

  while ((opt = getopt(argc, argv, "d:c:r:k:hgsv")) != -1) {
    switch (opt) {
      case 's':
        gbDontRunAsDaemon = true;
        console->info("I will ***NOT*** run as a daemon! (use ctrl+c to terminate)");
        break;

      case 'c':
        strcfgfile = optarg;
        break;

      case 'd': {
        console->info("Debug flags={}", optarg);
        break;
      }

      case 'r':
        rootFolder = optarg;
        console->info("Will use rootfolder = {}", rootFolder.c_str());
        break;

      case 'k':
        // Set system key
        vscp_hexStr2ByteArray(__vscp_key, 32, optarg);
        break;

      case 'g':
        copyleft();
        exit(0);
        break;

      case 'v':
        fprintf(stderr, "%s\n", MQTTVSCPD_DISPLAY_VERSION);
        exit(0);
        break;

      default:
      case 'h':
        help(argv[0]);
        exit(-1);
    }
  }

  console->info("Starting the VSCP MQTT daemon...");
  console->info("Configfile = {}", strcfgfile);


#ifndef WIN32
  if (!daemonize(&sid)) {
    console->error("Failed to initialize daemon process.");
    return -1;
  }

  if (!gbDontRunAsDaemon) {
    if (!writePidFile(PID_FILE, sid)) {
      console->warn("Writing pid file {} failed (access rights?).", PID_FILE);
    }
    else {
      gbPidFileWritten = true;
      console->debug("Writing pid file [{}] sid={}", PID_FILE, static_cast<unsigned int>(sid));
    }
  }
#endif // WIN32

#ifndef WIN32
  if (chdir((const char *) rootFolder.c_str())) {
    console->warn("Failed to change dir to rootdir.");
    if (-1 == chdir("/var/lib/vscp/mqttvscpd")) {
      console->warn("Unable to chdir to home folder [/var/lib/vscp/mqttvscpd] errno={}", errno);
    }
  }

  setupSignalHandlers();
#endif // !WIN32

  // Create the control object
  gpobj = new CControlObject();

  if (!gpobj->init(strcfgfile, rootFolder)) {
    console->critical("Can't initialize daemon. Exiting.\n");
#ifndef WIN32
    removePidFile();
#endif
    spdlog::drop_all();
    spdlog::shutdown();
    exit(EXIT_FAILURE);
  }

  // Console log
  auto console_sink = std::make_shared<spdlog::sinks::stdout_color_sink_mt>();
  if (gpobj->m_bEnableConsoleLog) {
    console_sink->set_level(gpobj->m_consoleLogLevel);
    console_sink->set_pattern(gpobj->m_consoleLogPattern);
  }
  else {
    console_sink->set_level(spdlog::level::off);
  }

  try {
    std::string logDir = gpobj->m_path_to_log_file;
    size_t slashPos    = logDir.find_last_of('/');
    if (std::string::npos != slashPos) {
      logDir = logDir.substr(0, slashPos);
      if (logDir.length() && !vscp_fileExists(logDir.c_str())) {
        if (!createDirectoryRecursive(logDir)) {
          console->error("Failed to create log directory {}. [{}]", logDir, strerror(errno));
        }
      }
    }

    // The file log, if it is enabled. A log file that cannot be opened must
    // not stop the daemon (spdlog throws): it then logs to the console only.
    std::vector<spdlog::sink_ptr> sinks{ console_sink };
    std::string fileLogError;
    if (gpobj->m_bEnableFileLog) {
      try {
        auto rotating_file_sink =
          std::make_shared<spdlog::sinks::rotating_file_sink_mt>(gpobj->m_path_to_log_file.c_str(),
                                                                 gpobj->m_max_log_size,
                                                                 gpobj->m_max_log_files);
        rotating_file_sink->set_level(gpobj->m_fileLogLevel);
        rotating_file_sink->set_pattern(gpobj->m_fileLogPattern);
        sinks.push_back(rotating_file_sink);
      }
      catch (const std::exception &ex) {
        fileLogError = ex.what();
      }
    }

    auto logger = std::make_shared<spdlog::async_logger>("logger",
                                                         sinks.begin(),
                                                         sinks.end(),
                                                         spdlog::thread_pool(),
                                                         spdlog::async_overflow_policy::block);
    logger->set_level(spdlog::level::trace);
    spdlog::register_logger(logger);
    spdlog::set_default_logger(logger);

    if (!fileLogError.empty()) {
      // Shown on the console even when the console log is off
      console->error("mqttvscpd: No log file {}: {}", gpobj->m_path_to_log_file, fileLogError);
      logger->error("No log file {}: {}", gpobj->m_path_to_log_file, fileLogError);
    }
  }
  catch (...) {
    console->critical("mqttvscpd: Unable to start the application due to spdlog setup failure. Exiting.");
    spdlog::drop_all();
    spdlog::shutdown();
    exit(EXIT_FAILURE);
  }

  console->debug("mqttvscpd: run.");

  if (!gpobj->run()) {
    console->critical("mqttvscpd: Unable to start the vscpd application. Exiting.");
#ifndef WIN32
    removePidFile();
#endif
    spdlog::drop_all();
    spdlog::shutdown();
    exit(EXIT_FAILURE);
  }

  console->debug("mqttvscpd: cleanup.");

  if (!gpobj->cleanup()) {
    console->critical("mqttvscpd: Unable to clean up the vscpd application.");
    spdlog::drop_all();
    spdlog::shutdown();
    exit(EXIT_FAILURE);
  }

  console->debug("mqttvscpd: Deleting the control object.");
  delete gpobj;

#ifndef WIN32
  removePidFile();
#endif
  gpobj = NULL;

  console->info("mqttvscpd: Bye, bye.");

  spdlog::drop_all();
  spdlog::shutdown();

  exit(EXIT_SUCCESS);
}

///////////////////////////////////////////////////////////////////////////////
// copyleft

/// Print the license (-g)
void
copyleft(void)
{
  fprintf(stderr, "\n\n");
  fprintf(stderr, "vscpd - ");
  fprintf(stderr, MQTTVSCPD_DISPLAY_VERSION);
  fprintf(stderr, "\n");
  fprintf(stderr, MQTTVSCPD_COPYRIGHT);
  fprintf(stderr, "\n");
  fprintf(stderr, "\n");
  fprintf(stderr,
          "The MIT License (MIT)"
          "\n"
          "Copyright (C) 2000-2026 Ake Hedman,  contributors,, contributors, the VSCP project\n"
          "<info@vscp.org>\n"
          "\n"
          "Permission is hereby granted, free of charge, to any person obtaining a "
          "copy\n"
          "of this software and associated documentation files (the 'Software'), "
          "to deal\n"
          "in the Software without restriction, including without limitation the "
          "rights\n"
          "to use, copy, modify, merge, publish, distribute, sublicense, and/or "
          "sell\n"
          "copies of the Software, and to permit persons to whom the Software is\n"
          "furnished to do so, subject to the following conditions:\n"
          "\n"
          "The above copyright notice and this permission notice shall be included "
          "in\n"
          "all copies or substantial portions of the Software.\n"
          "\n"
          "THE SOFTWARE IS PROVIDED 'AS IS', WITHOUT WARRANTY OF ANY KIND, EXPRESS "
          "OR\n"
          "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF "
          "MERCHANTABILITY,\n"
          "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL "
          "THE\n"
          "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\n"
          "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING "
          "FROM,\n"
          "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS "
          "IN THE\n"
          "SOFTWARE.\n");
  fprintf(stderr, "\n");
}

///////////////////////////////////////////////////////////////////////////////
// help

/// Print the command line help (-h)
void
help(char *szPrgname)
{
  fprintf(stderr,
          "Usage: %s [-hg] [-r rootfolder] [-c config-file] [-k key] "
          "-dd0,d1,d2...\n",
          szPrgname);
  fprintf(stderr, "\t-h\tThis help message.\n");
  fprintf(stderr, "\t-v\tPrint version. \n");
  fprintf(stderr, "\t-s\tStandalone (don't run as daemon). \n");
  fprintf(stderr, "\t-r\tSpecify VSCP root folder (default:%s). \n", VSCPD_DEFAULT_ROOT_FOLDER);
  fprintf(stderr, "\t-c\tSpecify a configuration file (with path). \n");
  fprintf(stderr, "\t-k\t32 byte encryption key string in hex format. \n");
  fprintf(stderr, "that should be used (default: %s).\n", VSCPD_DEFAULT_CONFIG_FILE);
  fprintf(stderr, "\t-g\tPrint MIT license.\n");
}
