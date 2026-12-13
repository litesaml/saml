<?php

namespace Litesaml\Models\Messages\Context;

use LightSaml\Helper;

/**
 * ID to give an outgoing request (AuthnRequest, LogoutRequest). Keep it, for example in the user
 * session, and pass it back as InResponseTo when handling the response.
 */
readonly class RequestId implements Context
{
    public function __construct(
        public string $value,
    ) {
    }

    public static function generate(): self
    {
        return new self(Helper::generateID());
    }
}
