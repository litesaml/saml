<?php

namespace Litesaml\Support;

use DateInterval;
use DateTimeImmutable;
use LightSaml\Model\Metadata\EntitiesDescriptor;
use LightSaml\Model\Metadata\EntityDescriptor;
use LightSaml\Model\Metadata\RoleDescriptor;

/**
 * validUntil and cacheDuration can be set at every level of a metadata document: the earliest
 * expiry and the shortest duration apply.
 *
 * @internal
 */
final readonly class MetadataValidity
{
    public function __construct(
        public ?DateTimeImmutable $validUntil = null,
        public ?DateInterval $cacheDuration = null,
    ) {
    }

    public static function of(EntitiesDescriptor|EntityDescriptor|RoleDescriptor $descriptor): self
    {
        $validUntil = $descriptor->getValidUntilDateTime();
        $cacheDuration = $descriptor->getCacheDuration();

        return new self(
            $validUntil !== null ? DateTimeImmutable::createFromMutable($validUntil) : null,
            $cacheDuration ? new DateInterval($cacheDuration) : null,
        );
    }

    public function restrictedBy(EntitiesDescriptor|EntityDescriptor|RoleDescriptor $descriptor): self
    {
        $other = self::of($descriptor);

        return new self(
            $this->validUntil === null || ($other->validUntil !== null && $other->validUntil < $this->validUntil)
                ? $other->validUntil
                : $this->validUntil,
            $this->cacheDuration === null || ($other->cacheDuration !== null && self::isShorter($other->cacheDuration, $this->cacheDuration))
                ? $other->cacheDuration
                : $this->cacheDuration,
        );
    }

    private static function isShorter(DateInterval $a, DateInterval $b): bool
    {
        $reference = new DateTimeImmutable('@0');

        return $reference->add($a) < $reference->add($b);
    }
}
