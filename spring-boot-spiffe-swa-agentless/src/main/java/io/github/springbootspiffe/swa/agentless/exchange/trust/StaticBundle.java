package io.github.springbootspiffe.swa.agentless.exchange.trust;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;

import io.github.springbootspiffe.swa.agentless.exchange.SwaIdentityException;

/**
 * A CA bundle that is already on disk, or already in memory. Read once and cached.
 *
 * @author bnasslahsen
 */
public final class StaticBundle implements RootCaProvider {

	private final Path path;

	private volatile byte[] cached;

	public StaticBundle(Path path) {
		this.path = Objects.requireNonNull(path, "path");
	}

	public StaticBundle(byte[] pem) {
		this.path = null;
		this.cached = Objects.requireNonNull(pem, "pem").clone();
	}

	@Override
	public byte[] extraRootCaPem() {
		byte[] local = this.cached;
		if (local == null) {
			try {
				local = Files.readAllBytes(this.path);
			}
			catch (IOException ex) {
				// A missing CA file is worth naming, rather than surfacing only as an unexplained TLS failure.
				throw new SwaIdentityException("cannot read the SWA CA bundle at " + this.path, ex);
			}
			this.cached = local;
		}
		return local.clone();
	}

	@Override
	public String toString() {
		return "StaticBundle[" + (this.path != null ? this.path : "inline, " + this.cached.length + " bytes") + "]";
	}
}
