<?php

namespace Litesaml\Models\Descriptors;

use DateInterval;
use DateTimeImmutable;

readonly class Idp extends Entity
{
    /**
     * @param string[]      $nameIdFormats
     * @param Certificate[] $additionalSigning
     */
    public function __construct(
        string $entityId,
        public Endpoint $sso,
        ?Endpoint $slo = null,
        ?Certificate $signing = null,
        array $nameIdFormats = [],
        array $additionalSigning = [],
        ?DateTimeImmutable $validUntil = null,
        ?DateInterval $cacheDuration = null,
    ) {
        parent::__construct($entityId, $slo, $signing, $nameIdFormats, $additionalSigning, $validUntil, $cacheDuration);
    }
}
