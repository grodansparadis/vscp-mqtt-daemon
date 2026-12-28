# Internal MQTT broker: capacity

How many messages the [internal MQTT broker](internal_mqtt_broker.md) can move, measured with the load tool `mqtt-bench` that comes with the source, and compared with Mosquitto 2.0 measured the same way.

## In short

The broker handles all clients in one thread, as Mosquitto does, so its limit is what one CPU core can do. On the test machine (an AMD FX-6350 from 2012, slow for each core) it moves:

* about **100 000 – 130 000 small QoS 0 messages a second** from one publisher to one subscriber,
* about **75 000 a second with QoS 1** and **60 000 with QoS 2**,
* **450 000 or more deliveries a second** when each message goes to many subscribers,
* about **120 000 1 KB messages** (125 MB/s) or **33 000 16 KB messages** (535 MB/s) a second.

That is 1.5 to 5 times what Mosquitto 2.0 did on the same machine, except for large messages, where both are about the same.

The broker uses about 3 µs of CPU time for a message in and one delivery out, and 1 – 7 µs for each more subscriber that gets it (more with many subscriber connections). A VSCP event in JSON is a few hundred bytes, so on a machine like the test machine you can plan for about 100 000 events a second in, or 400 000 – 500 000 deliveries a second out, before the delay starts to grow. That is far more than a VSCP system normally sends.

On other machines it scales with the speed of one core. As a rough guide (not measured): a modern desktop or server core does perhaps 2 – 3 times as much, a Raspberry Pi 5 about the same as the test machine, and a Raspberry Pi 4 perhaps a third to a half of it (30 000 – 50 000 small events a second).

## Measurements

The daemon from the release package (v26.12.171, Debian 13, x86_64) with only the internal broker and its own client, and Mosquitto 2.0 with `persistence false` and `log_dest none`, both with their default limits (20 messages in flight, 1000 queued). `mqtt-bench` ran on the same 6-core machine, so the broker and the load tool shared the CPUs. Messages are 64 bytes unless the table says otherwise. "1 → 10" is one publisher and ten subscribers that all get every message; *deliveries* count each message each subscriber got.

| Test | Internal broker | Mosquitto 2.0 |
| ---- | --------------- | ------------- |
| 1 → 1, QoS 0, 100 000 a second | all delivered, broker CPU 29 % | 92 000 a second, CPU 100 % |
| 1 → 1, QoS 0, 130 000 a second | all delivered, CPU 38 % | 92 000 a second, CPU 100 % |
| 1 → 1, QoS 0, as fast as possible | 136 000 a second, CPU 100 % | 91 000 a second |
| 1 → 1, QoS 1, as fast as possible | 75 000 a second | 23 000 a second |
| 1 → 1, QoS 2, as fast as possible | 62 000 a second | 12 700 a second |
| 1 → 10, QoS 0, as fast as possible | 459 000 deliveries a second, CPU 50 % | 69 000 a second |
| 10 → 10, 50 000 a second in | 470 000 deliveries a second, CPU 59 % | 77 000 a second |
| 1 → 100, 1 000 a second in | 100 000 deliveries a second, CPU 72 %, median delay 1.4 ms | 74 000 a second |
| 1 → 1, QoS 0, 1 KB, as fast as possible | 122 000 a second | 78 000 a second |
| 1 → 1, QoS 0, 16 KB, as fast as possible | 32 700 a second | 36 000 a second |
| 1 → 1, QoS 1, 1 KB, 20 000 a second | median delay below 0.1 ms, 99 % below 4 ms | 0.7 ms and 16 ms |

Read them as a guide, not as exact figures:

* Where the broker's CPU stayed below 100 %, the load tool or the machine was the limit, not the broker: the broker can do more than the table shows.
* With ten publishers and one subscriber, the single subscriber was the limit for both brokers (30 000 – 40 000 a second with both brokers at about 30 % CPU).
* The same test can differ by 20 – 40 % from one run to the next when other programs use the machine.
* The delay of QoS 0 messages sent at a fixed rate mostly comes from how the load tool spaces them, so the table only gives delays where they are reliable.

## When subscribers can not keep up

When messages come faster than a subscriber reads them, the broker keeps the ones it can not send yet for that subscriber, up to `max-queued-messages` (1000) messages, or `max-queued-bytes` bytes when that is set. More QoS 0 messages for it are then dropped and counted in `$SYS/broker/publish/messages/dropped`, as Mosquitto does; QoS 1 and 2 messages wait in the client's queue, with the same limits. The subscriber stays connected and gets new messages again as soon as it reads. Before the broker drops a message it first tries to send what is waiting, so a subscriber that reads gets all of a burst that is larger than the limit.

With `max-queued-messages` and `max-queued-bytes` both 0 nothing is dropped: the messages wait in memory until the client has 64 MB waiting, and then it is disconnected. Version 26.12.171 and older always worked that way for QoS 0 messages to a connected client: under overload the daemon then used more than 200 MB and messages came seconds late; now it used 26 MB in the same test.

To give a slow subscriber more room, raise `max-queued-messages` or set `max-queued-bytes`.

## Doing the measurement

`mqtt-bench` is built with the tests (not on Windows):

```bash
cmake -S . -B build -DMQTTVSCPD_BUILD_TESTS=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build -j4
build/tests/mqtt-bench -p 1883 -d 10                 # 1 -> 1, QoS 0, as fast as possible
build/tests/mqtt-bench -p 1883 -r 50000              # 50 000 messages a second
build/tests/mqtt-bench -p 1883 -S 10 -q 1            # 1 -> 10 with QoS 1
build/tests/mqtt-bench -p 1883 -P 10 -S 10 -T -r 5000 -b $(pidof mqttvscpd)
```

| Option | Default | Meaning |
| ------ | ------- | ------- |
| -p | 1883 | Port of the broker on 127.0.0.1. |
| -P | 1 | Publishers. |
| -S | 1 | Subscribers; each subscribes to `bench/#` and gets every message. |
| -q | 0 | QoS of the messages and subscriptions. |
| -s | 64 | Payload size in bytes (at least 8: the send time). |
| -d | 10 | Seconds to measure, after 2 seconds to warm up. |
| -r | 0 | Messages a second for each publisher (0: as fast as possible). |
| -T | | Each publisher has its own topic (`bench/t/<n>`), not all `bench/t`. |
| -b | | The broker's process id: shows its CPU use (Linux). |
| -w | 100 | QoS 1 and 2 messages each publisher has in flight. |

It prints the messages sent and delivered a second, the median and 99 % delay, and the broker's CPU use. The broker must let anonymous clients publish and subscribe to `bench/#` (or use a listener for the test). Use topics the daemon itself does not subscribe to (it subscribes to `vscp/#` by default), to measure the broker alone.

[filename](./bottom_copyright.md ':include')
