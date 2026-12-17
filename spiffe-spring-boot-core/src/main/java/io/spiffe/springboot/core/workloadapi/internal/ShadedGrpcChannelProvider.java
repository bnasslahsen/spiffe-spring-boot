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
import io.spiffe.workloadapi.internal.GrpcChannelProvider;
import io.spiffe.workloadapi.internal.ManagedChannelWrapper;

import java.net.URI;
import java.net.UnixDomainSocketAddress;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;

/**
 * The Workload API transport of java-spiffe's client, on {@code grpc-netty-shaded}: it runs on any platform with no
 * native Netty artifact and no clash with Reactor Netty.
 * <p>
 * Found by java-spiffe through {@link java.util.ServiceLoader}, so java-spiffe's platform-specific {@code grpc-netty-*}
 * artifacts are not needed. Unix sockets use epoll on Linux and JDK NIO elsewhere, each on a dedicated
 * single-threaded daemon event loop that closing the channel shuts down; {@code tcp://} addresses use gRPC's default
 * event loop. java-spiffe's executor is left to the gRPC stubs, which it already configures with it.
 *
 * @author bnasslahsen
 */
public final class ShadedGrpcChannelProvider implements GrpcChannelProvider {

    private static final ThreadFactory THREADS = r -> {
        Thread t = new Thread(r, "spiffe-workload-api");
        t.setDaemon(true);
        return t;
    };

    /**
     * Always true: shaded Netty works on every platform.
     *
     * @return true
     */
    @Override
    public boolean isSupported() {
        return true;
    }

    /**
     * Opens a plaintext channel to the address java-spiffe parsed and validated.
     *
     * @param address         a {@code unix://} or {@code tcp://} Workload API address
     * @param executorService java-spiffe's executor, used by its stubs, not by the channel
     * @return the channel, whose close also shuts down the event loop it owns
     */
    @Override
    @SuppressWarnings("deprecation")
    public ManagedChannelWrapper newChannel(URI address, ExecutorService executorService) {
        NettyChannelBuilder builder;
        EventLoopGroup group = null;
        if ("tcp".equals(address.getScheme())) {
            builder = NettyChannelBuilder.forAddress(address.getHost(), address.getPort());
        } else if (Epoll.isAvailable()) {
            group = new EpollEventLoopGroup(1, THREADS);
            builder = NettyChannelBuilder.forAddress(new DomainSocketAddress(address.getPath()))
                    .channelType(EpollDomainSocketChannel.class);
        } else {
            group = new NioEventLoopGroup(1, THREADS);
            builder = NettyChannelBuilder.forAddress(UnixDomainSocketAddress.of(address.getPath()))
                    .channelType(NioDomainSocketChannel.class);
        }
        if (group != null) {
            // gRPC sets SO_KEEPALIVE, which unix sockets don't support; clearing it avoids a startup warning.
            builder.eventLoopGroup(group).withOption(ChannelOption.SO_KEEPALIVE, null);
        }
        ManagedChannel channel = builder.usePlaintext()
                .overrideAuthority("localhost")
                .idleTimeout(Long.MAX_VALUE, TimeUnit.DAYS)
                .build();
        EventLoopGroup owned = group;
        // java-spiffe runs this before its own channel.shutdown() and then waits for the channel to terminate, within 6 seconds.
        // The forced shutdown here makes that prompt, and the loop is only stopped once the channel has terminated.
        return new ManagedChannelWrapper(channel, () -> close(channel, owned));
    }

    private static void close(ManagedChannel channel, EventLoopGroup group) {
        channel.shutdownNow();
        try {
            channel.awaitTermination(2, TimeUnit.SECONDS);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }
        if (group != null) {
            group.shutdownGracefully(0, 1, TimeUnit.SECONDS);
        }
    }
}
