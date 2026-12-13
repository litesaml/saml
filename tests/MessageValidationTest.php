<?php

namespace Tests;

use DOMDocument;
use DOMXPath;
use Litesaml\Enums\BindingType;
use Litesaml\Exceptions\SamlException;
use Litesaml\Models\Descriptors\Endpoint;
use Litesaml\Models\Descriptors\Sp;
use Litesaml\Models\Messages\Context\AssertionLifetime;
use Litesaml\Models\Messages\Context\Attribute;
use Litesaml\Models\Messages\Context\ContextList;
use Litesaml\Models\Messages\Context\InResponseTo;
use Litesaml\Models\Messages\Context\NameId;
use Litesaml\Models\Messages\Context\RequestId;
use Litesaml\Models\Messages\Context\SessionIndex;
use Litesaml\Models\Messages\Context\Validate;
use PHPUnit\Framework\Attributes\Test;

/**
 * GHSA-49gj-fqgq-mhw7 (logout messages, request IDs) and GHSA-wjvc-h9j4-mhfv (content of the
 * assertions issued by IdentityProviderWrapper).
 */
class MessageValidationTest extends TestCase
{
    #[Test]
    public function logout_request_requires_a_validate_context(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('A Validate context with the trusted issuer is required to handle this message');

        $response = $this->makeIdpWrapper($this->makeIdpWithSigning())->sendLogoutRequest($this->makeSp(), new ContextList(new NameId('user@example.com')));
        $this->makeSpWrapper()->handleLogoutRequest($this->makeGetRequest('/slo', $this->redirectParams($response)));
    }

    #[Test]
    public function unsigned_logout_request_is_rejected(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Invalid signature');

        $response = $this->makeIdpWrapper()->sendLogoutRequest($this->makeSp(), new ContextList(new NameId('user@example.com')));
        $this->makeSpWrapper()->handleLogoutRequest(
            $this->makeGetRequest('/slo', $this->redirectParams($response)),
            new ContextList(new Validate($this->makeIdpWithSigning())),
        );
    }

    #[Test]
    public function logout_request_for_another_destination_is_rejected(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Destination "https://other-sp.localhost/slo" does not match "https://sp.localhost/slo"');

        $otherSp = new Sp(
            entityId: 'https://other-sp.localhost',
            acs: new Endpoint('https://other-sp.localhost/acs', BindingType::REDIRECT),
            slo: new Endpoint('https://other-sp.localhost/slo', BindingType::REDIRECT),
        );
        $response = $this->makeIdpWrapper($this->makeIdpWithSigning())->sendLogoutRequest($otherSp, new ContextList(new NameId('user@example.com')));

        $this->makeSpWrapper()->handleLogoutRequest(
            $this->makeGetRequest('/slo', $this->redirectParams($response)),
            new ContextList(new Validate($this->makeIdpWithSigning())),
        );
    }

    #[Test]
    public function logout_response_must_answer_the_expected_request(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Response does not answer the expected request');

        $response = $this->makeIdpWrapper($this->makeIdpWithSigning())->sendLogoutResponse($this->makeSp(), new ContextList(new InResponseTo('OTHER')));

        $this->makeSpWrapper()->handleLogoutResponse(
            $this->makeGetRequest('/slo', $this->redirectParams($response)),
            new ContextList(new Validate($this->makeIdpWithSigning()), new InResponseTo('LOGOUT-REQUEST-ID')),
        );
    }

    #[Test]
    public function authn_request_uses_the_given_request_id(): void
    {
        $requestId = RequestId::generate();
        $response = $this->makeSpWrapper()->sendAuthnRequest($this->makeIdp(), new ContextList($requestId));

        $message = $this->makeIdpWrapper()->handleAuthnRequest($this->makeGetRequest('/sso', $this->redirectParams($response)));

        $this->assertSame($requestId->value, $message->id);
    }

    #[Test]
    public function full_sp_initiated_flow_with_request_id(): void
    {
        $requestId = RequestId::generate();
        $authnRequest = $this->makeSpWrapper()->sendAuthnRequest($this->makeIdp(), new ContextList($requestId));
        $received = $this->makeIdpWrapper()->handleAuthnRequest($this->makeGetRequest('/sso', $this->redirectParams($authnRequest)));

        $message = $this->roundTripAuthnResponse(
            $this->makeSp(),
            new ContextList(new InResponseTo($received->id), new NameId('user@example.com')),
            new ContextList(new InResponseTo($requestId->value)),
        );

        $this->assertSame($requestId->value, $message->inResponseTo);
    }

    #[Test]
    public function issued_assertion_is_bound_to_the_service_provider_and_time_limited(): void
    {
        $before = time();
        $xpath = $this->issuedResponse($this->makeSp(), new ContextList(
            new InResponseTo('REQUEST-ID'),
            new SessionIndex('SESSION-1'),
            new Attribute(name: 'email', values: ['user@example.com']),
        ));

        $this->assertSame('REQUEST-ID', $xpath->evaluate('string(/samlp:Response/@InResponseTo)'));
        $this->assertSame('https://sp.localhost', $xpath->evaluate('string(//saml:Conditions/saml:AudienceRestriction/saml:Audience)'));
        $this->assertSame('https://sp.localhost/acs', $xpath->evaluate('string(//saml:SubjectConfirmationData/@Recipient)'));
        $this->assertSame('REQUEST-ID', $xpath->evaluate('string(//saml:SubjectConfirmationData/@InResponseTo)'));
        $this->assertSame('SESSION-1', $xpath->evaluate('string(//saml:AuthnStatement/@SessionIndex)'));
        $this->assertSame(1.0, $xpath->evaluate('count(//saml:AuthnStatement/saml:AuthnContext/saml:AuthnContextClassRef)'));

        $notOnOrAfter = strtotime($xpath->evaluate('string(//saml:Conditions/@NotOnOrAfter)'));
        $this->assertGreaterThanOrEqual($before + AssertionLifetime::DEFAULT, $notOnOrAfter);
        $this->assertLessThanOrEqual(time() + AssertionLifetime::DEFAULT, $notOnOrAfter);
        $this->assertSame($notOnOrAfter, strtotime($xpath->evaluate('string(//saml:SubjectConfirmationData/@NotOnOrAfter)')));
    }

    #[Test]
    public function issued_assertion_lifetime_can_be_configured(): void
    {
        $xpath = $this->issuedResponse($this->makeSp(), new ContextList(new AssertionLifetime(60)));

        $notOnOrAfter = strtotime($xpath->evaluate('string(//saml:Conditions/@NotOnOrAfter)'));
        $this->assertLessThanOrEqual(time() + 60, $notOnOrAfter);
    }

    #[Test]
    public function no_attribute_statement_is_issued_without_attributes(): void
    {
        $xpath = $this->issuedResponse($this->makeSp(), new ContextList(new NameId('user@example.com')));

        $this->assertSame(0.0, $xpath->evaluate('count(//saml:AttributeStatement)'));
        $this->assertSame(1.0, $xpath->evaluate('count(//saml:Assertion)'));
    }

    #[Test]
    public function a_single_encrypted_assertion_is_issued_when_any_attribute_is_encrypted(): void
    {
        $xpath = $this->issuedResponse($this->makeSpWithEncryption(), new ContextList(
            new Attribute(name: 'email', values: ['user@example.com']),
            new Attribute(name: 'roles', values: ['admin'], encrypted: true),
        ));

        $this->assertSame(0.0, $xpath->evaluate('count(//saml:Assertion)'));
        $this->assertSame(1.0, $xpath->evaluate('count(//saml:EncryptedAssertion)'));
    }

    private function issuedResponse(Sp $sp, ContextList $context): DOMXPath
    {
        $response = $this->makeIdpWrapper()->sendAuthnResponse($sp, $context);
        $xml = (string) gzinflate((string) base64_decode($this->redirectParams($response)['SAMLResponse'], true));

        $doc = new DOMDocument();
        $doc->loadXML($xml);
        $xpath = new DOMXPath($doc);
        $xpath->registerNamespace('samlp', 'urn:oasis:names:tc:SAML:2.0:protocol');
        $xpath->registerNamespace('saml', 'urn:oasis:names:tc:SAML:2.0:assertion');

        return $xpath;
    }
}
