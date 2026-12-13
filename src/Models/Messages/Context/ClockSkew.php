<?php

namespace Litesaml\Models\Messages\Context;

/**
 * Tolerated clock difference with the other party, in seconds, when checking validity times.
 */
readonly class ClockSkew implements Context
{
    public const DEFAULT = 120;

    public function __construct(
        public int $seconds,
    ) {
    }
}
