<?php

namespace Litesaml\Models\Descriptors;

use DateInterval;
use DateTimeImmutable;

abstract readonly class Entity
{
    /**
     * @param string[]               $nameIdFormats
     * @param Certificate[]          $additionalSigning other signing certificates, e.g. during a key rollover
     * @param DateTimeImmutable|null $validUntil        when the metadata this entity was read from expires
     * @param DateInterval|null      $cacheDuration     how long that metadata may be cached
     */
    public function __construct(
        public string $entityId,
        public ?Endpoint $slo = null,
        public ?Certificate $signing = null,
        public array $nameIdFormats = [],
        public array $additionalSigning = [],
        public ?DateTimeImmutable $validUntil = null,
        public ?DateInterval $cacheDuration = null,
    ) {
    }

    /**
     * Every certificate this entity may sign with.
     *
     * @return Certificate[]
     */
    public function signingCertificates(): array
    {
        return $this->signing === null ? $this->additionalSigning : [$this->signing, ...$this->additionalSigning];
    }
}
