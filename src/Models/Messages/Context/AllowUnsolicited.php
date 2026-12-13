<?php

namespace Litesaml\Models\Messages\Context;

/**
 * Accept an AuthnResponse that answers no request (IdP-initiated SSO). Without it,
 * ServiceProviderWrapper::handleAuthnResponse() requires an InResponseTo context.
 *
 * Unsolicited responses expose the SP to login CSRF: only accept them on an endpoint that needs
 * IdP-initiated SSO, and pass a ReplayStore there.
 */
readonly class AllowUnsolicited implements Context
{
}
