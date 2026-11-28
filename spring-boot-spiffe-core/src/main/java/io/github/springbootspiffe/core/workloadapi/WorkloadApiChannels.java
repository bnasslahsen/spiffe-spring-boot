package io.github.springbootspiffe.core.workloadapi;

import java.net.UnixDomainSocketAddress;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;

import io.grpc.ManagedChannel;
import io.grpc.netty.shaded.io.grpc.netty.NettyChannelBuilder;
import io.grpc.netty.shaded.io.netty.channel.EventLoopGroup;
import io.grpc.netty.shaded.io.netty.channel.epoll.Epoll;
import io.grpc.netty.shaded.io.netty.channel.epoll.EpollDomainSocketChannel;
import io.grpc.netty.shaded.io.netty.channel.epoll.EpollEventLoopGroup;
import io.grpc.netty.shaded.io.netty.channel.nio.NioEventLoopGroup;
import io.grpc.netty.shaded.io.netty.channel.socket.nio.NioDomainSocketChannel;
import io.grpc.netty.shaded.io.netty.channel.unix.DomainSocketAddress;

/**
 * Opens a plaintext gRPC channel to the Workload API: epoll on Linux, JDK NIO unix sockets elsewhere, plain TCP when asked.
 *
 * @author bnasslahsen
 */
public final class WorkloadApiChannels {

	private WorkloadApiChannels() {
	}

	/** A channel plus the event loop it owns, closed together. */
	public record OwnedChannel(ManagedChannel channel, EventLoopGroup eventLoop) implements AutoCloseable {

		@Override
		public void close() {
			this.channel.shutdownNow();
			try {
				this.channel.awaitTermination(2, TimeUnit.SECONDS);
			}
			catch (InterruptedException ex) {
				Thread.currentThread().interrupt();
			}
			if (this.eventLoop != null) {
				this.eventLoop.shutdownGracefully(0, 1, TimeUnit.SECONDS);
			}
		}
	}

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
		}
		else if (Epoll.isAvailable()) {
			group = new EpollEventLoopGroup(1, threads);
			builder = NettyChannelBuilder.forAddress(new DomainSocketAddress(address.target()))
					.channelType(EpollDomainSocketChannel.class)
					.eventLoopGroup(group);
		}
		else {
			group = new NioEventLoopGroup(1, threads);
			builder = NettyChannelBuilder.forAddress(UnixDomainSocketAddress.of(address.target()))
					.channelType(NioDomainSocketChannel.class)
					.eventLoopGroup(group);
		}
		ManagedChannel channel = builder.usePlaintext()
				.overrideAuthority("localhost")
				.idleTimeout(Long.MAX_VALUE, TimeUnit.DAYS)
				.build();
		return new OwnedChannel(channel, group);
	}
}
