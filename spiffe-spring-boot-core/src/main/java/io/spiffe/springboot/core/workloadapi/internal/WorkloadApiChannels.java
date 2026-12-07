package io.spiffe.springboot.core.workloadapi.internal;

import io.grpc.ManagedChannel;
import io.grpc.netty.shaded.io.grpc.netty.NettyChannelBuilder;
import io.grpc.netty.shaded.io.netty.channel.ChannelOption;
import io.grpc.netty.shaded.io.netty.channel.EventLoopGroup;
import io.grpc.netty.shaded.io.netty.channel.epoll.Epoll;
import io.grpc.netty.shaded.io.netty.channel.epoll.EpollDomainSocketChannel;
import io.grpc.netty.shaded.io.netty.channel.epoll.EpollEventLoopGroup;
import io.grpc.netty.shaded.io.netty.channel.nio.NioEventLoopGroup;
import io.grpc.netty.shaded.io.netty.channel.socket.nio.NioDomainSocketChannel;
import io.grpc.netty.shaded.io.netty.channel.unix.DomainSocketAddress;
import io.spiffe.springboot.core.workloadapi.WorkloadApiAddress;

import java.net.UnixDomainSocketAddress;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;

/**
 * Opens a plaintext gRPC channel to the Workload API: epoll on Linux, JDK NIO unix sockets elsewhere, plain TCP when
 * asked.
 * <p>
 * Unix socket channels get a dedicated single-threaded daemon event loop, which {@link OwnedChannel#close()} shuts
 * down; TCP channels use gRPC's default event loop.
 *
 * @author bnasslahsen
 */
public final class WorkloadApiChannels {

    private WorkloadApiChannels() {
    }

    /**
     * A channel plus the event loop it owns, closed together.
     * <p>
     * {@link #close()} shuts the channel down immediately, waits up to two seconds for it to terminate, then shuts the
     * event loop down.
     *
     * @param channel   the gRPC channel to the Workload API
     * @param eventLoop the event loop created for the channel, or null when gRPC's default one is used
     */
    public record OwnedChannel(ManagedChannel channel, EventLoopGroup eventLoop) implements AutoCloseable {

        @Override
        public void close() {
            this.channel.shutdownNow();
            try {
                this.channel.awaitTermination(2, TimeUnit.SECONDS);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            if (this.eventLoop != null) {
                this.eventLoop.shutdownGracefully(0, 1, TimeUnit.SECONDS);
            }
        }
    }

    /**
     * Opens a channel to the given address.
     * <p>
     * The channel uses plaintext, {@code localhost} as authority, and an idle timeout long enough to keep it from ever
     * going idle. gRPC connects lazily, so this method does not fail when nothing listens at the address.
     *
     * @param address the Workload API endpoint
     * @return the channel and the event loop it owns; the caller must close it
     */
    @SuppressWarnings("deprecation")
    public static OwnedChannel open(WorkloadApiAddress address) {
        ThreadFactory threads = r -> {
            Thread t = new Thread(r, "spiffe-workload-api");
            t.setDaemon(true);
            return t;
        };
        NettyChannelBuilder builder;
        EventLoopGroup group = null;
        if (!address.isUnix()) {
            builder = NettyChannelBuilder.forTarget(address.target());
        } else if (Epoll.isAvailable()) {
            group = new EpollEventLoopGroup(1, threads);
            builder = NettyChannelBuilder.forAddress(new DomainSocketAddress(address.target()))
                    .channelType(EpollDomainSocketChannel.class)
                    .eventLoopGroup(group);
        } else {
            group = new NioEventLoopGroup(1, threads);
            builder = NettyChannelBuilder.forAddress(UnixDomainSocketAddress.of(address.target()))
                    .channelType(NioDomainSocketChannel.class)
                    .eventLoopGroup(group);
        }
        if (address.isUnix()) {
            // gRPC sets SO_KEEPALIVE, which unix sockets don't support; clearing it avoids a startup warning.
            builder.withOption(ChannelOption.SO_KEEPALIVE, null);
        }
        ManagedChannel channel = builder.usePlaintext()
                .overrideAuthority("localhost")
                .idleTimeout(Long.MAX_VALUE, TimeUnit.DAYS)
                .build();
        return new OwnedChannel(channel, group);
    }
}
