package com.dpi.engine;

import com.dpi.pcap.PcapWriter;
import com.dpi.pcap.RawPacket;
import com.dpi.parser.*;
import com.dpi.types.*;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CountDownLatch;

/**
 * FastPathThread processes packets assigned by the load balancer.
 * Each worker thread performs:
 * - Packet parsing
 * - Application classification
 * - Rule application
 * - Statistics tracking
 */
public class FastPathThread implements Runnable {
    private final BlockingQueue<RawPacket> inputQueue;
    private final Map<FiveTuple, Connection> flows;
    private final RuleManager ruleManager;
    private final DPIStats stats;
    private final CountDownLatch completionLatch;
    private final PcapWriter pcapWriter;

    public FastPathThread(BlockingQueue<RawPacket> inputQueue,
                         Map<FiveTuple, Connection> flows,
                         RuleManager ruleManager,
                         DPIStats stats,
                         CountDownLatch completionLatch,
                         PcapWriter pcapWriter) {
        this.pcapWriter = pcapWriter;
        this.inputQueue = inputQueue;
        this.flows = flows;
        this.ruleManager = ruleManager;
        this.stats = stats;
        this.completionLatch = completionLatch;
    }

    @Override
    public void run() {
        try {
            while (true) {
                RawPacket rawPacket = inputQueue.take();

                // Check for sentinel value (empty data array)
                if (rawPacket.data.length == 0) {
                    break;
                }

                processPacket(rawPacket);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            System.err.println("FastPathThread interrupted");
        } finally {
            completionLatch.countDown();
        }
    }

    private void processPacket(RawPacket rawPacket) {
        stats.incTotalPackets();
        stats.addTotalBytes(rawPacket.data.length);

        // Parse packet
        ParsedPacket parsed = new ParsedPacket();
        if (!PacketParser.parse(rawPacket, parsed)) {
            return;
        }

        // Track protocol statistics
        if (parsed.hasTCP) {
            stats.incTcpPackets();
        } else if (parsed.hasUDP) {
            stats.incUdpPackets();
        }

        // Extract five-tuple
        FiveTuple tuple = extractFiveTuple(parsed);
        if (tuple == null) {
            return;
        }

        // Get or create connection
        Connection connection = flows.computeIfAbsent(tuple, t -> new Connection(t));

        // Classify flow
        classifyFlow(parsed, connection);

        // Apply rules
        if (ruleManager.isBlocked(tuple.getSrcIp(), connection.getAppType(), 
                                 connection.getSni())) {
            connection.setAction(PacketAction.DROP);
            stats.incDroppedPackets();
        } else {
            connection.setAction(PacketAction.FORWARD);
            stats.incForwardedPackets();
            try {
                pcapWriter.writePacket(rawPacket);
            } catch (java.io.IOException e) {
                System.err.println("Could not write packet: " + e.getMessage());
            }
        }

        connection.incPacketsIn();
        connection.addBytesIn(rawPacket.data.length);
        connection.updateLastSeen();
    }

    private FiveTuple extractFiveTuple(ParsedPacket parsed) {
        return FlowClassifier.extractFiveTuple(parsed);
    }

    private void classifyFlow(ParsedPacket parsed, Connection connection) {
        FlowClassifier.classify(parsed, connection);
    }
}
