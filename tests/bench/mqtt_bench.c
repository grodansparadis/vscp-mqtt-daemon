// mqtt-bench: load test for an MQTT broker (the internal broker of mqttvscpd,
// Mosquitto or any other). P publishers send to S subscribers on 127.0.0.1;
// it prints what was sent and delivered per second, the latency (each payload
// carries its send time) and, with -b, the broker's CPU use.
//
//   mqtt-bench -p port [-P pubs] [-S subs] [-q qos] [-s size] [-d secs]
//              [-r msgs/s per publisher, 0 = as fast as possible]
//              [-T (one topic per publisher)] [-b broker pid (Linux)]
//              [-w max QoS 1/2 messages in flight per publisher]
//
// Subscribers subscribe to bench/#. See docs/internal_mqtt_broker_performance.md.
//
// The MIT License (MIT) - Copyright © 2000-2027 Ake Hedman, the VSCP project
#define _GNU_SOURCE
#include <mosquitto.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int port = 1883, npub = 1, nsub = 1, qos = 0, size = 64, secs = 10, rate = 0, pertopic = 0, bpid = 0, window = 100;
static atomic_int running = 1, measuring = 0;
static atomic_llong sent = 0, recvd = 0;
#define NB 64
static atomic_llong hist[NB]; // latency buckets: 2^(i/2) microseconds

static int64_t now_ns(void)
{
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (int64_t) t.tv_sec * 1000000000 + t.tv_nsec;
}

static double bucket_us(int i) { return __builtin_pow(2.0, i / 2.0); }

static void on_msg(struct mosquitto *m, void *u, const struct mosquitto_message *msg)
{
  (void) m;
  (void) u;
  if (!atomic_load(&measuring) || msg->payloadlen < 8) return;
  atomic_fetch_add(&recvd, 1);
  int64_t ts;
  memcpy(&ts, msg->payload, 8);
  double us = (now_ns() - ts) / 1000.0;
  int b = 0;
  while (b < NB - 1 && bucket_us(b + 1) <= us) b++;
  atomic_fetch_add(&hist[b], 1);
}

static atomic_int subscribed = 0;
static void on_sub(struct mosquitto *m, void *u, int mid, int n, const int *g)
{
  (void) m; (void) u; (void) mid; (void) n; (void) g;
  atomic_fetch_add(&subscribed, 1);
}

static void *sub_thread(void *arg)
{
  char id[32];
  snprintf(id, sizeof id, "bsub%ld", (long) arg);
  struct mosquitto *m = mosquitto_new(id, true, NULL);
  mosquitto_message_callback_set(m, on_msg);
  mosquitto_subscribe_callback_set(m, on_sub);
  if (mosquitto_connect(m, "127.0.0.1", port, 60) != MOSQ_ERR_SUCCESS) { fprintf(stderr, "sub connect failed\n"); exit(1); }
  mosquitto_subscribe(m, NULL, "bench/#", qos);
  while (atomic_load(&running)) mosquitto_loop(m, 100, 1);
  mosquitto_disconnect(m);
  mosquitto_destroy(m);
  return NULL;
}

typedef struct { atomic_int inflight; } pubstate;
static void on_pub(struct mosquitto *m, void *u, int mid)
{
  (void) m; (void) mid;
  atomic_fetch_sub(&((pubstate *) u)->inflight, 1);
}

static void *pub_thread(void *arg)
{
  long i = (long) arg;
  char id[32], topic[64];
  snprintf(id, sizeof id, "bpub%ld", i);
  snprintf(topic, sizeof topic, pertopic ? "bench/t/%ld" : "bench/t", i);
  pubstate st = { 0 };
  struct mosquitto *m = mosquitto_new(id, true, &st);
  mosquitto_publish_callback_set(m, on_pub);
  if (mosquitto_connect(m, "127.0.0.1", port, 60) != MOSQ_ERR_SUCCESS) { fprintf(stderr, "pub connect failed\n"); exit(1); }
  char *payload = calloc(1, size < 8 ? 8 : size);
  int64_t next = now_ns(), gap = rate ? 1000000000LL / rate : 0;
  while (atomic_load(&running)) {
    int burst = 0;
    while (burst < 50 && atomic_load(&running)) {
      if (qos == 0 ? mosquitto_want_write(m) : atomic_load(&st.inflight) >= window) break;
      if (rate) {
        if (now_ns() < next) break;
        next += gap;
      }
      int64_t ts = now_ns();
      memcpy(payload, &ts, 8);
      if (qos) atomic_fetch_add(&st.inflight, 1);
      if (mosquitto_publish(m, NULL, topic, size < 8 ? 8 : size, payload, qos, false) != MOSQ_ERR_SUCCESS) {
        if (qos) atomic_fetch_sub(&st.inflight, 1);
        break;
      }
      if (atomic_load(&measuring)) atomic_fetch_add(&sent, 1);
      burst++;
    }
    mosquitto_loop(m, rate ? 1 : 0, 1);
    if (rate && !mosquitto_want_write(m)) {
      int64_t d = next - now_ns();
      if (d > 200000) usleep(d / 2000);
    }
  }
  mosquitto_disconnect(m);
  mosquitto_loop(m, 100, 1);
  mosquitto_destroy(m);
  free(payload);
  return NULL;
}

static long cpu_ticks(int pid)
{
  if (!pid) return 0;
  char p[64], buf[1024];
  snprintf(p, sizeof p, "/proc/%d/stat", pid);
  FILE *f = fopen(p, "r");
  if (!f) return 0;
  size_t n = fread(buf, 1, sizeof buf - 1, f);
  fclose(f);
  buf[n] = 0;
  char *s = strrchr(buf, ')');
  long ut = 0, stt = 0;
  // fields after ')': state(3) ... utime(14) stime(15)
  sscanf(s + 2, "%*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %ld %ld", &ut, &stt);
  return ut + stt;
}

int main(int argc, char **argv)
{
  int c;
  while ((c = getopt(argc, argv, "p:P:S:q:s:d:r:Tb:w:")) != -1) switch (c) {
      case 'p': port = atoi(optarg); break;
      case 'P': npub = atoi(optarg); break;
      case 'S': nsub = atoi(optarg); break;
      case 'q': qos = atoi(optarg); break;
      case 's': size = atoi(optarg); break;
      case 'd': secs = atoi(optarg); break;
      case 'r': rate = atoi(optarg); break;
      case 'T': pertopic = 1; break;
      case 'b': bpid = atoi(optarg); break;
      case 'w': window = atoi(optarg); break;
      default: return 2;
    }
  mosquitto_lib_init();
  pthread_t th[4096];
  int nt = 0;
  for (long i = 0; i < nsub; i++) pthread_create(&th[nt++], NULL, sub_thread, (void *) i);
  for (int i = 0; i < 100 && atomic_load(&subscribed) < nsub; i++) usleep(50000);
  if (atomic_load(&subscribed) < nsub) { fprintf(stderr, "subscribers not ready\n"); return 1; }
  for (long i = 0; i < npub; i++) pthread_create(&th[nt++], NULL, pub_thread, (void *) i);
  sleep(2); // warm up
  long t0 = cpu_ticks(bpid);
  int64_t s0 = now_ns();
  atomic_store(&measuring, 1);
  sleep(secs);
  atomic_store(&measuring, 0);
  double el = (now_ns() - s0) / 1e9;
  long t1 = cpu_ticks(bpid);
  usleep(300000);
  atomic_store(&running, 0);
  for (int i = 0; i < nt; i++) pthread_join(th[i], NULL);
  long long tot = 0;
  for (int i = 0; i < NB; i++) tot += hist[i];
  double p50 = 0, p99 = 0;
  long long acc = 0;
  for (int i = 0; i < NB; i++) {
    acc += hist[i];
    if (!p50 && acc >= tot * 0.50) p50 = bucket_us(i + 1);
    if (!p99 && acc >= tot * 0.99) p99 = bucket_us(i + 1);
  }
  double cpu = bpid ? (t1 - t0) / (double) sysconf(_SC_CLK_TCK) / el * 100 : -1;
  printf("pubs=%d subs=%d qos=%d size=%d rate=%d sent/s=%.0f delivered/s=%.0f p50<%.0fus p99<%.0fus brokercpu=%.0f%%\n",
         npub, nsub, qos, size, rate, sent / el, recvd / el, p50, p99, cpu);
  mosquitto_lib_cleanup();
  return 0;
}
