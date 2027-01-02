// mqtt_file.h
//
// Writing the broker's private files.
//
// This file is part of the VSCP (https://www.vscp.org)
//
// The MIT License (MIT)
//
// Copyright © 2000-2027 Ake Hedman, the VSCP project <info@vscp.org>
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// Files the broker writes that hold secrets or message contents (the
// dynamic security file with its password hashes, the persistence file with
// queued messages): created readable by the owner only, and replaced in one
// step.

#ifndef VSCP_BROKER_MQTT_FILE_H
#define VSCP_BROKER_MQTT_FILE_H

#include <cstdio>
#include <string>

#ifdef WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace vscpbroker {

/*!
  Create (or empty) a file that only its owner may read and write (0600 on
  POSIX, also when it already existed with a wider mode), before it is
  opened and written with a stream. On Windows the file inherits the
  folder's access rights, as other files there do.
  @return false if the file can not be created
*/
inline bool
createPrivateFile(const std::string &path)
{
#ifdef WIN32
  FILE *f = std::fopen(path.c_str(), "wb");
  if (!f) {
    return false;
  }
  std::fclose(f);
  return true;
#else
  int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, S_IRUSR | S_IWUSR);
  if (fd < 0) {
    return false;
  }
  bool ok = (::fchmod(fd, S_IRUSR | S_IWUSR) == 0);
  ::close(fd);
  return ok;
#endif
}

/*!
  Replace target with the finished temporary file. POSIX rename() replaces
  in one step; on Windows MoveFileEx does, where remove() and rename() would
  lose the old file if the rename failed.
  @return false if the file could not be replaced (target is unchanged)
*/
inline bool
replaceFile(const std::string &tmp, const std::string &target)
{
#ifdef WIN32
  return MoveFileExA(tmp.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
#else
  return std::rename(tmp.c_str(), target.c_str()) == 0;
#endif
}

} // namespace vscpbroker

#endif
