<?php

namespace Litesaml\Models\Messages\Context;

use LightSaml\Store\Id\IdStoreInterface;

/**
 * Store of the assertion IDs already accepted. An assertion whose ID is in the store is rejected as
 * a replay. Use a store shared by all your application servers and kept at least until the
 * assertions expire.
 */
readonly class ReplayStore implements Context
{
    public function __construct(
        public IdStoreInterface $store,
    ) {
    }
}
