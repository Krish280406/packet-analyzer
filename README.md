# Packet Analyzer (DPI Engine)

A Deep Packet Inspection (DPI) engine written in Java. It reads a PCAP file,
works out which app each connection belongs to (YouTube, Facebook, etc.) using the
TLS SNI, HTTP Host header or DNS query, and applies block rules by app, domain or IP.

No frameworks, no database. Plain Java 11+, built with Maven.

## How it works

```
PcapReader -> PacketParser -> FiveTuple -> Connection (flow table)
          -> classifyFlow (SNI / HTTP Host / DNS) -> RuleManager -> counters + report
```

- PcapReader reads the 24 byte global header and then each packet
- PacketParser reads the Ethernet, IPv4, TCP and UDP headers
- Extractors pull the domain name out of the TLS ClientHello, HTTP request or DNS query
- Each flow is tracked by its 5-tuple, so a flow only needs to be classified once
- RuleManager decides if a packet is blocked (by source IP, app or domain)
- Multi-thread mode: a load balancer hands packets to worker threads by a hash of the flow
  through blocking queues. A CountDownLatch tells the main thread when the workers finish

## Project structure

```
src/main/java/com/dpi/
  engine/     DPIEngine, MultiThreadedDPIEngine, LoadBalancerThread, FastPathThread, RuleManager
  parser/     PacketParser, ParsedPacket
  extractor/  SNIExtractor, HTTPHostExtractor, DNSExtractor
  pcap/       PcapReader, RawPacket
  types/      AppType, Connection, ConnectionState, DPIStats, FiveTuple, PacketAction
  threading/  ThreadSafeQueue
src/test/java/com/dpi/   JUnit tests (23)
generate_test_pcap.py    makes test_dpi.pcap
```

## Build and test

```
mvn clean package
```

## Make test traffic

```
python3 generate_test_pcap.py
```

This creates test_dpi.pcap with 77 packets: 16 TLS connections, 2 HTTP, 4 DNS and 5 packets from a blocked IP.

## Run (single thread)

```
java -jar target/packet-analyzer-2.0.0.jar test_dpi.pcap output.pcap
java -jar target/packet-analyzer-2.0.0.jar test_dpi.pcap output.pcap --block-app YouTube
java -jar target/packet-analyzer-2.0.0.jar test_dpi.pcap output.pcap --block-domain facebook.com
java -jar target/packet-analyzer-2.0.0.jar test_dpi.pcap output.pcap --block-ip 192.168.1.50
```

## Run (multi thread)

```
java -cp target/packet-analyzer-2.0.0.jar com.dpi.engine.MultiThreadedDPIEngine test_dpi.pcap output.pcap --threads 4
java -cp target/packet-analyzer-2.0.0.jar com.dpi.engine.MultiThreadedDPIEngine test_dpi.pcap output.pcap --threads 4 --block-app YouTube
```

## Results I checked

- Blocking YouTube drops 2 packets (the ClientHello and the DNS lookup for youtube.com)
- Blocking facebook.com drops 2 (the ClientHello and the DNS lookup)
- Blocking IP 192.168.1.50 drops 5 in single thread mode
- Blocking domain facebook.com blocks www.facebook.com but not notfacebook.com (suffix match)
- Multi-thread mode gives the same drop counts as single thread mode on every run, because each flow stays on one worker

## Known problems (things I plan to fix)

- The output pcap is written by both engines (multi-thread output order can differ from the input)
- A TLS ClientHello split over two packets is not detected
Ecat > README.md << 'EOF'
# Packet Analyzer (DPI Engine)

A Deep Packet Inspection (DPI) engine written in Java. It reads a PCAP file,
works out which app each connection belongs to (YouTube, Facebook, etc.) using the
TLS SNI, HTTP Host header or DNS query, and applies block rules by app, domain or IP.

No frameworks, no database. Plain Java 11+, built with Maven.

## How it works

```
PcapReader -> PacketParser -> FiveTuple -> Connection (flow table)
          -> classifyFlow (SNI / HTTP Host / DNS) -> RuleManager -> counters + report
```

- PcapReader reads the 24 byte global header and then each packet
- PacketParser reads the Ethernet, IPv4, TCP and UDP headers
- Extractors pull the domain name out of the TLS ClientHello, HTTP request or DNS query
- Each flow is tracked by its 5-tuple, so a flow only needs to be classified once
- RuleManager decides if a packet is blocked (by source IP, app or domain)
- Multi-thread mode: a load balancer hands packets to worker threads by a hash of the flow
  through blocking queues. A CountDownLatch tells the main thread when the workers finish

## Project structure

```
src/main/java/com/dpi/
  engine/     DPIEngine, MultiThreadedDPIEngine, LoadBalancerThread, FastPathThread, RuleManager
  parser/     PacketParser, ParsedPacket
  extractor/  SNIExtractor, HTTPHostExtractor, DNSExtractor
  pcap/       PcapReader, RawPacket
  types/      AppType, Connection, ConnectionState, DPIStats, FiveTuple, PacketAction
  threading/  ThreadSafeQueue
src/test/java/com/dpi/   JUnit tests (23)
generate_test_pcap.py    makes test_dpi.pcap
```

## Build and test

```
mvn clean package
```

## Make test traffic

```
python3 generate_test_pcap.py
```

This creates test_dpi.pcap with 77 packets: 16 TLS connections, 2 HTTP, 4 DNS and 5 packets from a blocked IP.

## Run (single thread)

```
java -jar target/packet-analyzer-2.0.0.jar test_dpi.pcap output.pcap
java -jar target/packet-analyzer-2.0.0.jar test_dpi.pcap output.pcap --block-app YouTube
java -jar target/packet-analyzer-2.0.0.jar test_dpi.pcap output.pcap --block-domain facebook.com
java -jar target/packet-analyzer-2.0.0.jar test_dpi.pcap output.pcap --block-ip 192.168.1.50
```

## Run (multi thread)

```
java -cp target/packet-analyzer-2.0.0.jar com.dpi.engine.MultiThreadedDPIEngine test_dpi.pcap output.pcap --threads 4
java -cp target/packet-analyzer-2.0.0.jar com.dpi.engine.MultiThreadedDPIEngine test_dpi.pcap output.pcap --threads 4 --block-app YouTube
```

## Results I checked

- Blocking YouTube drops 2 packets (the ClientHello and the DNS lookup for youtube.com)
- Blocking facebook.com drops 2 (the ClientHello and the DNS lookup)
- Blocking IP 192.168.1.50 drops 5 in single thread mode
- Blocking domain facebook.com blocks www.facebook.com but not notfacebook.com (suffix match)
- Multi-thread mode gives the same drop counts as single thread mode on every run, because each flow stays on one worker

## Known problems (things I plan to fix)

- The output pcap is written by both engines (multi-thread output order can differ from the input)
- A TLS ClientHello split over two packets is not detected

## Big capture and benchmark

```
python3 generate_big_pcap.py --flows 20000
mvn -q clean compile
python3 benchmark.py big_test.pcap --app YouTube
```

generate_big_pcap.py also prints how many packets each --block-app rule should drop,
worked out without the Java code, so the engines can be checked against it.

## Using the engines from code

```java
DPIEngine engine = new DPIEngine("test_dpi.pcap", "out.pcap");
engine.addBlockRule("app", "YouTube");
engine.process();
System.out.println(engine.getStats().getDroppedPackets());   // 2
```

MultiThreadedDPIEngine has the same getStats() and getFlows().

## How a flow gets its label

FlowClassifier is the one place that decides what application a flow is. The single-thread
engine, the worker threads and the load balancer all call it:

- port 443: read the SNI from the TLS ClientHello and match it against the app list
- port 80: read the HTTP Host header and label the flow HTTP
- port 53: read the DNS query name and label the flow by app (DNS if the app is unknown)

A new protocol rule goes into this one class.

## Command line and reports

```
java -jar target/packet-analyzer-2.0.0.jar input.pcap output.pcap [options]

  --threads N           multi-thread engine with N workers (default: single thread)
  --block-ip IP         drop packets from this source IP
  --block-app NAME      drop every flow of this application
  --block-domain NAME   drop flows to this domain and its subdomains
  --report FILE         write a report (.json or .csv)
```

A JSON report has the settings, the rules applied, the packet stats, the number of flows
per application, and one entry per flow. A CSV report has one row per flow.
Flows are sorted, so the same input always gives the same file.

## Rules file

```
java -jar target/packet-analyzer-2.0.0.jar in.pcap out.pcap --rules rules.txt
```

One rule per line. Blank lines and anything after # are ignored.

```
block app YouTube
block ip 192.168.1.50
block domain facebook.com
```

A mistake is reported with the file name and line number, and nothing is processed.
--rules can be given more than once and mixed with --block-ip, --block-app and --block-domain.
