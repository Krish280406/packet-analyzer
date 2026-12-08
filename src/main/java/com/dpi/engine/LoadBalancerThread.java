package com.dpi.engine;

import com.dpi.parser.PacketParser;
import com.dpi.parser.ParsedPacket;
import com.dpi.pcap.RawPacket;
import com.dpi.types.FiveTuple;
import com.dpi.util.IpUtils;
import java.util.concurrent.BlockingQueue;

/**
 * LoadBalancerThread distributes incoming packets across multiple worker threads
 * keeping every flow on one worker (symmetric five-tuple hash).
 */
public class LoadBalancerThread implements Runnable {
    private final BlockingQueue<RawPacket> inputQueue;
    private final BlockingQueue<RawPacket>[] workerQueues;
    private final int numWorkers;
    private int currentWorker = 0;

    public LoadBalancerThread(BlockingQueue<RawPacket> inputQueue,
                             BlockingQueue<RawPacket>[] workerQueues,
                             int numWorkers) {
        this.inputQueue = inputQueue;
        this.workerQueues = workerQueues;
        this.numWorkers = numWorkers;
    }

    // Packets of one flow always go to the same worker, in order.
    // Packets without an IP header are spread round-robin.
    private int pickWorker(RawPacket packet) {
        ParsedPacket parsed = new ParsedPacket();
        if (PacketParser.parse(packet, parsed) && parsed.hasIP) {
            FiveTuple tuple = new FiveTuple(IpUtils.toLong(parsed.srcIp), IpUtils.toLong(parsed.destIp),
                                            parsed.srcPort, parsed.destPort, parsed.protocol);
            return FlowAffinity.workerFor(tuple, numWorkers);
        }
        int worker = currentWorker;
        currentWorker = (currentWorker + 1) % numWorkers;
        return worker;
    }

    @Override
    public void run() {
        try {
            while (true) {
                RawPacket packet = inputQueue.take();

                // Check for sentinel value (empty data array)
                if (packet.data.length == 0) {
                    // Distribute sentinel to all workers to signal end
                    for (BlockingQueue<RawPacket> queue : workerQueues) {
                        RawPacket sentinel = new RawPacket();
                        sentinel.data = new byte[0];
                        queue.put(sentinel);
                    }
                    break;
                }

                // Same flow -> same worker
                workerQueues[pickWorker(packet)].put(packet);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            System.err.println("LoadBalancerThread interrupted");
        }
    }
}
