<?php

namespace Tests;

use DateInterval;
use LightSaml\Context\Model\SerializationContext;
use LightSaml\Credential\KeyHelper;
use LightSaml\Credential\X509Certificate;
use LightSaml\Model\Metadata\EntitiesDescriptor;
use LightSaml\Model\Metadata\EntityDescriptor;
use LightSaml\Model\XmlDSig\SignatureWriter;
use Litesaml\Exceptions\SamlException;
use Litesaml\Models\Descriptors\Certificate;
use Litesaml\Models\Descriptors\Entity;
use Litesaml\Models\Descriptors\EntityList;
use Litesaml\Models\Descriptors\Idp;
use Litesaml\Models\Descriptors\Sp;
use Litesaml\Support\MetadataParser;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

/**
 * Signature, key rollover and validity of parsed metadata.
 */
class MetadataTrustTest extends TestCase
{
    private const MD = 'xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"';

    #[Test]
    public function accepts_metadata_signed_with_the_trusted_certificate(): void
    {
        $idp = MetadataParser::parse($this->sign($this->idp()), $this->trusted());

        $this->assertInstanceOf(Idp::class, $idp);
        $this->assertEquals('https://idp.localhost', $idp->entityId);
    }

    #[Test]
    public function accepts_a_federation_signed_with_the_trusted_certificate(): void
    {
        $list = MetadataParser::parse($this->sign($this->federation($this->idp() . $this->sp())), $this->trusted());

        $this->assertInstanceOf(EntityList::class, $list);
        $this->assertCount(2, $list->entities);
    }

    #[Test]
    public function rejects_unsigned_metadata_when_a_certificate_is_trusted(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Metadata is not signed');

        MetadataParser::parse($this->idp(), $this->trusted());
    }

    #[Test]
    public function rejects_a_federation_where_only_an_entity_is_signed(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Metadata is not signed');

        $signed = $this->withoutDeclaration($this->sign($this->idp()));

        MetadataParser::parse($this->federation($signed . $this->sp()), $this->trusted());
    }

    #[Test]
    public function rejects_metadata_signed_with_another_certificate(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Invalid metadata signature');

        MetadataParser::parse($this->sign($this->idp(), $this->makeOtherCertificate()), $this->trusted());
    }

    #[Test]
    public function rejects_tampered_metadata(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Invalid metadata signature');

        $xml = str_replace('https://idp.localhost/sso', 'https://evil.localhost/sso', $this->sign($this->idp()));

        MetadataParser::parse($xml, $this->trusted());
    }

    #[Test]
    public function rejects_wrapped_metadata(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Invalid metadata signature');

        // The genuine entity is buried in Extensions, and its signature copied to a forged root.
        $genuine = $this->withoutDeclaration($this->sign($this->idp()));
        $start = (int) strpos($genuine, '<ds:Signature');
        $signature = substr($genuine, $start, (int) strpos($genuine, '</ds:Signature>') + strlen('</ds:Signature>') - $start);
        $forged = '<md:EntityDescriptor ' . self::MD . ' entityID="https://idp.localhost" ID="_evil">' . $signature
            . '<md:Extensions>' . str_replace($signature, '', $genuine) . '</md:Extensions>'
            . '<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
            . '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://evil.localhost/sso"/>'
            . '</md:IDPSSODescriptor></md:EntityDescriptor>';

        MetadataParser::parse($forged, $this->trusted());
    }

    #[Test]
    public function keeps_every_signing_certificate(): void
    {
        $old = $this->trusted();
        $new = $this->makeOtherCertificate();

        foreach ([$this->idp(keys: $this->key($old, 'signing') . $this->key($new, 'signing')), $this->sp(keys: $this->key($old, 'signing') . $this->key($new, 'signing'))] as $xml) {
            $entity = $this->parseEntity($xml);

            $this->assertSameCertificates([$old, $new], $entity->signingCertificates());
            $this->assertSameCertificates([$old], [$entity->signing]);
            $this->assertSameCertificates([$new], $entity->additionalSigning);
        }
    }

    #[Test]
    public function a_key_without_use_applies_to_signing_and_encryption(): void
    {
        $sp = $this->parseEntity($this->sp(keys: $this->key($this->trusted())));

        $this->assertInstanceOf(Sp::class, $sp);
        $this->assertSameCertificates([$this->trusted()], [$sp->signing]);
        $this->assertSameCertificates([$this->trusted()], [$sp->encryption]);
        $this->assertSame([], $sp->additionalSigning);
    }

    #[Test]
    public function keys_with_an_explicit_use_come_first(): void
    {
        $any = $this->makeOtherCertificate();
        $declared = $this->trusted();
        $sp = $this->parseEntity($this->sp(keys: $this->key($any) . $this->key($declared, 'signing') . $this->key($declared, 'encryption')));

        $this->assertInstanceOf(Sp::class, $sp);
        $this->assertSameCertificates([$declared, $any], $sp->signingCertificates());
        $this->assertSameCertificates([$declared], [$sp->encryption]);
    }

    #[Test]
    public function validity_is_null_when_not_declared(): void
    {
        $idp = $this->parseEntity($this->idp());

        $this->assertNull($idp->validUntil);
        $this->assertNull($idp->cacheDuration);
    }

    #[Test]
    public function exposes_the_earliest_expiry_and_the_shortest_cache_duration(): void
    {
        $list = MetadataParser::parse($this->federation(
            $this->idp('validUntil="2099-01-01T00:00:00Z" cacheDuration="PT1H"') . $this->sp(role: 'validUntil="2097-01-01T00:00:00Z" cacheDuration="P2D"'),
            'validUntil="2098-01-01T00:00:00Z" cacheDuration="P1D"',
        ));

        $this->assertInstanceOf(EntityList::class, $list);
        [$idp, $sp] = $list->entities;
        $this->assertEquals('2098-01-01', $idp->validUntil?->format('Y-m-d'));
        $this->assertEquals(new DateInterval('PT1H'), $idp->cacheDuration);
        $this->assertEquals('2097-01-01', $sp->validUntil?->format('Y-m-d'));
        $this->assertEquals(new DateInterval('P1D'), $sp->cacheDuration);
    }

    #[Test]
    public function accepts_expired_metadata_by_default(): void
    {
        $idp = $this->parseEntity($this->idp($this->validUntil('-1 day')));

        $this->assertLessThan(time(), $idp->validUntil?->getTimestamp());
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function expiredLevels(): array
    {
        return ['entity' => ['-1 day', '+1 day'], 'role' => ['+1 day', '-1 day']];
    }

    #[Test]
    #[DataProvider('expiredLevels')]
    public function rejects_expired_metadata_on_request(string $entity, string $role): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Metadata has expired');

        MetadataParser::parse($this->idp($this->validUntil($entity), $this->validUntil($role)), rejectExpired: true);
    }

    #[Test]
    public function tolerates_clock_skew_and_missing_validity_when_rejecting_expired_metadata(): void
    {
        $this->assertInstanceOf(Idp::class, MetadataParser::parse($this->idp($this->validUntil('-30 seconds')), rejectExpired: true));
        $this->assertInstanceOf(Idp::class, MetadataParser::parse($this->idp($this->validUntil('+1 day')), rejectExpired: true));
        $this->assertInstanceOf(Idp::class, MetadataParser::parse($this->idp(), rejectExpired: true));
    }

    #[Test]
    public function rejects_an_expired_federation_on_request(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Metadata has expired');

        MetadataParser::parse($this->federation($this->idp(), $this->validUntil('-1 day')), rejectExpired: true);
    }

    #[Test]
    public function leaves_expired_entities_out_of_a_federation_on_request(): void
    {
        $nested = $this->federation($this->idp(), $this->validUntil('-1 day'));
        $xml = $this->federation($this->idp($this->validUntil('-1 day')) . $this->sp() . $nested);

        $list = MetadataParser::parse($xml, rejectExpired: true);
        $this->assertInstanceOf(EntityList::class, $list);
        $this->assertCount(1, $list->entities);
        $this->assertInstanceOf(Sp::class, $list->entities[0]);

        $all = MetadataParser::parse($xml);
        $this->assertInstanceOf(EntityList::class, $all);
        $this->assertCount(3, $all->entities);
    }

    private function parseEntity(string $xml): Entity
    {
        $entity = MetadataParser::parse($xml);
        $this->assertInstanceOf(Entity::class, $entity);

        return $entity;
    }

    private function trusted(): Certificate
    {
        $certificate = $this->makeIdpWithSigning()->signing;
        $this->assertNotNull($certificate);

        return $certificate;
    }

    private function validUntil(string $time): string
    {
        return 'validUntil="' . gmdate('Y-m-d\TH:i:s\Z', (int) strtotime($time)) . '"';
    }

    private function idp(string $attributes = '', string $role = '', string $keys = ''): string
    {
        return '<md:EntityDescriptor ' . self::MD . ' entityID="https://idp.localhost" ' . $attributes . '>'
            . '<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" ' . $role . '>' . $keys
            . '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.localhost/sso"/>'
            . '</md:IDPSSODescriptor></md:EntityDescriptor>';
    }

    private function sp(string $attributes = '', string $role = '', string $keys = ''): string
    {
        return '<md:EntityDescriptor ' . self::MD . ' entityID="https://sp.localhost" ' . $attributes . '>'
            . '<md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" ' . $role . '>' . $keys
            . '<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.localhost/acs" index="1"/>'
            . '</md:SPSSODescriptor></md:EntityDescriptor>';
    }

    private function federation(string $entities, string $attributes = ''): string
    {
        return '<md:EntitiesDescriptor ' . self::MD . ' ' . $attributes . '>' . $entities . '</md:EntitiesDescriptor>';
    }

    private function key(Certificate $certificate, ?string $use = null): string
    {
        return '<md:KeyDescriptor' . ($use !== null ? ' use="' . $use . '"' : '') . '>'
            . '<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>'
            . $this->x509($certificate)->getData()
            . '</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>';
    }

    private function x509(Certificate $certificate): X509Certificate
    {
        return (new X509Certificate())->loadPem($certificate->publicKey->toPem());
    }

    private function sign(string $xml, ?Certificate $certificate = null): string
    {
        $certificate ??= $this->trusted();
        $this->assertNotNull($certificate->privateKey);

        $descriptor = str_starts_with($xml, '<md:EntitiesDescriptor') ? EntitiesDescriptor::loadXml($xml) : EntityDescriptor::loadXml($xml);
        $descriptor->setID('_metadata');

        $context = new SerializationContext();
        $descriptor->serialize($context->getDocument(), $context);

        // Signed once complete: lightsaml's EntitiesDescriptor signs itself before adding its entities.
        $root = $context->getDocument()->documentElement;
        $this->assertNotNull($root);
        (new SignatureWriter($this->x509($certificate), KeyHelper::createPrivateKey($certificate->privateKey->toPem(), '')))->serialize($root, $context);

        return (string) $context->getDocument()->saveXML();
    }

    private function withoutDeclaration(string $xml): string
    {
        return trim((string) preg_replace('/^<\?xml[^>]*\?>/', '', $xml));
    }

    /**
     * @param Certificate[]        $expected
     * @param (Certificate|null)[] $actual
     */
    private function assertSameCertificates(array $expected, array $actual): void
    {
        $data = fn (?Certificate $certificate) => $certificate !== null ? preg_replace('/\s/', '', $this->x509($certificate)->getData()) : null;

        $this->assertSame(array_map($data, $expected), array_map($data, $actual));
    }
}
