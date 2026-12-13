<?php

namespace Litesaml\Models\Messages\Context;

/**
 * ID of the request a message answers.
 *
 * - When handling a response: the ID of the request you sent (see RequestId). The response is
 *   rejected if it does not answer that request.
 * - When sending a response: the ID of the request you are answering.
 */
readonly class InResponseTo implements Context
{
    public function __construct(
        public string $value,
    ) {
    }
}
