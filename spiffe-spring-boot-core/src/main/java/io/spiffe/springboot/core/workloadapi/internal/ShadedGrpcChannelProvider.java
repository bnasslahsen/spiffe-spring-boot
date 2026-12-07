package io.spiffe.springboot.core.workloadapi.internal;

import io.spiffe.springboot.core.workloadapi.WorkloadApiAddress;
import io.spiffe.workloadapi.internal.GrpcChannelProvider;
import io.spiffe.workloadapi.internal.ManagedChannelWrapper;

import java.net.URI;
import java.util.concurrent.ExecutorService;

/**
 * The Workload API transport of java-spiffe's client, on {@code grpc-netty-shaded}: it runs on any platform with no
 * native Netty artifact and no clash with Reactor Netty.
 * <p>
 * Found by java-spiffe through {@link java.util.ServiceLoader}, so java-spiffe's platform-specific {@code grpc-netty-*}
 * artifacts are not needed. Channels come from {@link WorkloadApiChannels}: epoll on Linux, JDK NIO unix sockets
 * elsewhere, plain TCP when asked. java-spiffe's executor is left to the gRPC stubs, which it already configures with
 * it.
 *
 * @author bnasslahsen
 */
public final class ShadedGrpcChannelProvider implements GrpcChannelProvider {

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
     * Opens a channel to the address java-spiffe parsed and validated.
     *
     * @param address         a {@code unix://} or {@code tcp://} Workload API address
     * @param executorService java-spiffe's executor, used by its stubs, not by the channel
     * @return the channel, whose close also shuts down the event loop it owns
     */
    @Override
    public ManagedChannelWrapper newChannel(URI address, ExecutorService executorService) {
        WorkloadApiChannels.OwnedChannel owned = WorkloadApiChannels.open(WorkloadApiAddress.parse(address.toString()));
        return new ManagedChannelWrapper(owned.channel(), owned::close);
    }
}
