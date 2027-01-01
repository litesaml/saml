<?php

namespace Litesaml\Support;

use DateTimeImmutable;
use DOMDocument;
use LightSaml\Model\Metadata\EntitiesDescriptor;
use LightSaml\Model\Metadata\EntityDescriptor;
use LightSaml\Model\Metadata\IdpSsoDescriptor;
use LightSaml\Model\Metadata\KeyDescriptor;
use LightSaml\Model\Metadata\SpSsoDescriptor;
use LightSaml\Model\Metadata\SSODescriptor;
use LightSaml\Model\XmlDSig\SignatureXmlReader;
use LightSaml\SamlConstants;
use Litesaml\Enums\BindingType;
use Litesaml\Exceptions\SamlException;
use Litesaml\Models\Descriptors\Certificate;
use Litesaml\Models\Descriptors\Endpoint;
use Litesaml\Models\Descriptors\Entity;
use Litesaml\Models\Descriptors\EntityList;
use Litesaml\Models\Descriptors\Idp;
use Litesaml\Models\Descriptors\PublicKey;
use Litesaml\Models\Descriptors\Sp;
use Litesaml\Models\Messages\Context\ClockSkew;

final class MetadataParser
{
    /**
     * @param Certificate|null $trustedCertificate when given, the metadata must be signed with its key
     * @param bool             $rejectExpired      refuse metadata whose validUntil has passed; an expired entity of a
     *                                             federation is left out of the list
     */
    public static function parse(string $xml, ?Certificate $trustedCertificate = null, bool $rejectExpired = false): Entity|EntityList
    {
        $doc = new DOMDocument();
        $doc->loadXML($xml);

        $descriptor = $doc->documentElement->localName === 'EntitiesDescriptor'
            ? EntitiesDescriptor::loadXml($xml)
            : EntityDescriptor::loadXml($xml);

        if ($trustedCertificate !== null) {
            self::assertSigned($descriptor, $trustedCertificate);
        }

        if ($descriptor instanceof EntityDescriptor) {
            $entity = self::parseEntityDescriptor($descriptor, new MetadataValidity());
            if ($rejectExpired && self::isExpired($entity->validUntil)) {
                throw new SamlException('Metadata has expired');
            }

            return $entity;
        }

        if ($rejectExpired && self::isExpired(MetadataValidity::of($descriptor)->validUntil)) {
            throw new SamlException('Metadata has expired');
        }

        $entities = self::parseEntitiesDescriptor($descriptor, new MetadataValidity());
        if ($rejectExpired) {
            $entities = array_values(array_filter($entities, fn (Entity $entity) => !self::isExpired($entity->validUntil)));
        }

        return new EntityList($entities);
    }

    private static function assertSigned(EntitiesDescriptor|EntityDescriptor $descriptor, Certificate $trustedCertificate): void
    {
        $signature = $descriptor->getSignature();
        if (!$signature instanceof SignatureXmlReader) {
            throw new SamlException('Metadata is not signed');
        }

        if (!SignatureVerifier::verify($signature, [$trustedCertificate]) || !SignatureVerifier::coversDocumentRoot($signature)) {
            throw new SamlException('Invalid metadata signature');
        }
    }

    private static function isExpired(?DateTimeImmutable $validUntil): bool
    {
        return $validUntil !== null && $validUntil->getTimestamp() <= time() - ClockSkew::DEFAULT;
    }

    /**
     * @return Entity[]
     */
    private static function parseEntitiesDescriptor(EntitiesDescriptor $descriptor, MetadataValidity $parent): array
    {
        $validity = $parent->restrictedBy($descriptor);

        $entities = [];
        foreach ($descriptor->getAllItems() as $item) {
            if ($item instanceof EntitiesDescriptor) {
                array_push($entities, ...self::parseEntitiesDescriptor($item, $validity));
            } else {
                $entities[] = self::parseEntityDescriptor($item, $validity);
            }
        }

        return $entities;
    }

    private static function parseEntityDescriptor(EntityDescriptor $entityDescriptor, MetadataValidity $parent): Entity
    {
        $validity = $parent->restrictedBy($entityDescriptor);

        $idpDescriptor = $entityDescriptor->getFirstIdpSsoDescriptor();
        if ($idpDescriptor) {
            return self::parseIdp($entityDescriptor, $idpDescriptor, $validity->restrictedBy($idpDescriptor));
        }

        $spDescriptor = $entityDescriptor->getFirstSpSsoDescriptor();
        if ($spDescriptor) {
            return self::parseSp($entityDescriptor, $spDescriptor, $validity->restrictedBy($spDescriptor));
        }

        throw new SamlException('No SSO descriptor found in metadata');
    }

    private static function parseIdp(EntityDescriptor $entityDescriptor, IdpSsoDescriptor $idpDescriptor, MetadataValidity $validity): Idp
    {
        $ssoService = $idpDescriptor->getFirstSingleSignOnService();
        if (!$ssoService?->getLocation() || !$ssoService->getBinding()) {
            throw new SamlException('No SSO service found in IdP metadata');
        }

        $signing = self::parseCertificates($idpDescriptor, KeyDescriptor::USE_SIGNING);

        return new Idp(
            entityId: $entityDescriptor->getEntityID(),
            sso: new Endpoint($ssoService->getLocation(), BindingType::fromUrn($ssoService->getBinding())),
            slo: self::parseSlo($idpDescriptor),
            signing: $signing[0] ?? null,
            nameIdFormats: $idpDescriptor->getAllNameIDFormats() ?? [],
            additionalSigning: array_slice($signing, 1),
            validUntil: $validity->validUntil,
            cacheDuration: $validity->cacheDuration,
        );
    }

    private static function parseSp(EntityDescriptor $entityDescriptor, SpSsoDescriptor $spDescriptor, MetadataValidity $validity): Sp
    {
        $acsService = $spDescriptor->getFirstAssertionConsumerService();
        if (!$acsService?->getLocation() || !$acsService->getBinding()) {
            throw new SamlException('No ACS service found in SP metadata');
        }

        $signing = self::parseCertificates($spDescriptor, KeyDescriptor::USE_SIGNING);

        return new Sp(
            entityId: $entityDescriptor->getEntityID(),
            acs: new Endpoint($acsService->getLocation(), BindingType::fromUrn($acsService->getBinding())),
            slo: self::parseSlo($spDescriptor),
            signing: $signing[0] ?? null,
            encryption: self::parseCertificates($spDescriptor, KeyDescriptor::USE_ENCRYPTION)[0] ?? null,
            nameIdFormats: $spDescriptor->getAllNameIDFormats() ?? [],
            additionalSigning: array_slice($signing, 1),
            validUntil: $validity->validUntil,
            cacheDuration: $validity->cacheDuration,
        );
    }

    /**
     * Certificates declared for the given use, then those of KeyDescriptors without a use, which
     * apply to both signing and encryption.
     *
     * @return Certificate[]
     */
    private static function parseCertificates(SSODescriptor $descriptor, string $use): array
    {
        $declared = [];
        $unspecified = [];
        foreach ($descriptor->getAllKeyDescriptors() ?? [] as $keyDescriptor) {
            $data = $keyDescriptor->getCertificate()?->getData();
            if (!$data) {
                continue;
            }

            if ($keyDescriptor->getUse() === $use) {
                $declared[] = new Certificate(publicKey: new PublicKey($data));
            } elseif (!$keyDescriptor->getUse()) {
                $unspecified[] = new Certificate(publicKey: new PublicKey($data));
            }
        }

        return [...$declared, ...$unspecified];
    }

    /**
     * SLO is optional: endpoints with a binding this library does not support (e.g. SOAP) are skipped.
     */
    private static function parseSlo(SSODescriptor $descriptor): ?Endpoint
    {
        foreach ($descriptor->getAllSingleLogoutServices() as $sloService) {
            $location = $sloService->getLocation();
            $binding = $sloService->getBinding();

            if (!$location || !$binding) {
                throw new SamlException('Invalid SLO service found in metadata');
            }

            if (in_array($binding, [SamlConstants::BINDING_SAML2_HTTP_REDIRECT, SamlConstants::BINDING_SAML2_HTTP_POST], true)) {
                return new Endpoint($location, BindingType::fromUrn($binding));
            }
        }

        return null;
    }
}
