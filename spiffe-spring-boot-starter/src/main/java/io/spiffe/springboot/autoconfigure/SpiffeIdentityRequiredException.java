package io.spiffe.springboot.autoconfigure;

import java.util.List;

/**
 * Thrown at startup when settings that restrict callers are configured but there is no SPIFFE identity to enforce them.
 *
 * @author bnasslahsen
 */
class SpiffeIdentityRequiredException extends IllegalStateException {

    private static final long serialVersionUID = 1L;

    private final List<String> restrictions;

    SpiffeIdentityRequiredException(List<String> restrictions) {
        super(restrictions + " would not be enforced: there is no SPIFFE identity");
        this.restrictions = List.copyOf(restrictions);
    }

    List<String> restrictions() {
        return this.restrictions;
    }
}
