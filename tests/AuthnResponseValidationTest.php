<?php

namespace Tests;

use DateTime;
use LightSaml\Context\Model\SerializationContext;
use LightSaml\Credential\KeyHelper;
use LightSaml\Credential\X509Certificate;
use LightSaml\Helper;
use LightSaml\Model\Assertion\Assertion;
use LightSaml\Model\Assertion\AudienceRestriction;
use LightSaml\Model\Assertion\AuthnContext;
use LightSaml\Model\Assertion\AuthnStatement;
use LightSaml\Model\Assertion\Conditions;
use LightSaml\Model\Assertion\Issuer;
use LightSaml\Model\Assertion\NameID;
use LightSaml\Model\Assertion\Subject;
use LightSaml\Model\Assertion\SubjectConfirmation;
use LightSaml\Model\Assertion\SubjectConfirmationData;
use LightSaml\Model\Protocol\Response;
use LightSaml\Model\Protocol\Status as LightSamlStatus;
use LightSaml\Model\Protocol\StatusCode;
use LightSaml\Model\XmlDSig\SignatureWriter;
use LightSaml\SamlConstants;
use LightSaml\Store\Id\IdArrayStore;
use Litesaml\Enums\Status;
use Litesaml\Exceptions\SamlException;
use Litesaml\Models\Messages\AuthnResponse;
use Litesaml\Models\Messages\Context\AllowUnsolicited;
use Litesaml\Models\Messages\Context\ClockSkew;
use Litesaml\Models\Messages\Context\ContextList;
use Litesaml\Models\Messages\Context\InResponseTo;
use Litesaml\Models\Messages\Context\ReplayStore;
use Litesaml\Models\Messages\Context\Validate;
use PHPUnit\Framework\Attributes\Test;
use RobRichards\XMLSecLibs\XMLSecurityKey;

/**
 * GHSA-49gj-fqgq-mhw7: ServiceProviderWrapper::handleAuthnResponse() must check the signature, the
 * issuer, the destination, InResponseTo and, for each assertion, the bearer subject confirmation,
 * the validity window, the audience and replays.
 */
class AuthnResponseValidationTest extends TestCase
{
    private const SP = 'https://sp.localhost';
    private const ACS = 'https://sp.localhost/acs';
    private const IDP = 'https://idp.localhost';

    #[Test]
    public function requires_a_validate_context(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('A Validate context with the trusted issuer is required to handle this message');

        $this->handle($this->response(), new ContextList());
    }

    #[Test]
    public function accepts_a_valid_signed_response(): void
    {
        $message = $this->handle($this->response());

        $this->assertTrue($message->isSuccess());
        $this->assertEquals('user@example.com', $message->nameId?->value);
    }

    #[Test]
    public function rejects_a_forged_unsigned_response(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Invalid signature');

        $this->handle($this->response(signResponse: false));
    }

    #[Test]
    public function accepts_a_response_where_only_the_assertion_is_signed(): void
    {
        $message = $this->handle($this->response(signResponse: false, signAssertions: true));

        $this->assertEquals('user@example.com', $message->nameId?->value);
    }

    #[Test]
    public function rejects_an_unsigned_assertion_next_to_a_signed_one_when_the_response_is_unsigned(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Invalid signature');

        $response = $this->response(signResponse: false, signAssertions: true);
        $response->addAssertion($this->assertion('attacker@example.com'));

        $this->handle($response);
    }

    #[Test]
    public function rejects_an_assertion_issued_for_another_service_provider(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Assertion audience does not include "https://sp.localhost"');

        $this->handle($this->response(audience: 'https://other-sp.localhost'));
    }

    #[Test]
    public function rejects_an_assertion_without_audience_restriction(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Assertion has no AudienceRestriction');

        $this->handle($this->response(audience: null));
    }

    #[Test]
    public function rejects_an_assertion_without_conditions(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Assertion has no Conditions');

        $response = $this->response(signResponse: false);
        $response->getFirstAssertion()?->setConditions(null);

        $this->handle($this->sign($response));
    }

    #[Test]
    public function rejects_an_expired_assertion(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Assertion has expired');

        $this->handle($this->response(notOnOrAfter: time() - 3600, confirmationNotOnOrAfter: time() + 300));
    }

    #[Test]
    public function rejects_an_assertion_that_is_not_valid_yet(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Assertion is not valid yet');

        $this->handle($this->response(notBefore: time() + 3600));
    }

    #[Test]
    public function applies_the_clock_skew(): void
    {
        $response = $this->response(notBefore: time() + 60);

        $this->assertTrue($this->handle($response)->isSuccess());

        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Assertion is not valid yet');
        $this->handle($response, new ContextList(new Validate($this->makeIdpWithSigning()), new AllowUnsolicited(), new ClockSkew(0)));
    }

    #[Test]
    public function rejects_an_expired_subject_confirmation(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Assertion has no valid bearer subject confirmation for this service provider');

        $this->handle($this->response(confirmationNotOnOrAfter: time() - 3600));
    }

    #[Test]
    public function rejects_a_subject_confirmation_for_another_recipient(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Assertion has no valid bearer subject confirmation for this service provider');

        $this->handle($this->response(recipient: 'https://other-sp.localhost/acs'));
    }

    #[Test]
    public function rejects_a_response_for_another_destination(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Destination "https://other-sp.localhost/acs" does not match "https://sp.localhost/acs"');

        $this->handle($this->response(destination: 'https://other-sp.localhost/acs'));
    }

    #[Test]
    public function rejects_a_response_from_another_issuer(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Response issuer "https://other-idp.localhost" is not the expected issuer "https://idp.localhost"');

        $this->handle($this->response(responseIssuer: 'https://other-idp.localhost'));
    }

    #[Test]
    public function rejects_an_assertion_from_another_issuer(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Assertion issuer "https://other-idp.localhost" is not the expected issuer "https://idp.localhost"');

        $this->handle($this->response(assertionIssuer: 'https://other-idp.localhost'));
    }

    #[Test]
    public function checks_in_response_to_when_the_request_id_is_given(): void
    {
        $context = fn (string $id) => new ContextList(new Validate($this->makeIdpWithSigning()), new InResponseTo($id));

        $this->assertTrue($this->handle($this->response(inResponseTo: 'REQUEST-ID'), $context('REQUEST-ID'))->isSuccess());

        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Response does not answer the expected request');
        $this->handle($this->response(inResponseTo: 'OTHER-REQUEST-ID'), $context('REQUEST-ID'));
    }

    #[Test]
    public function rejects_an_unsolicited_response_when_the_request_id_is_given(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Unsolicited response rejected: it answers no request');

        $this->handle($this->response(), new ContextList(new Validate($this->makeIdpWithSigning()), new InResponseTo('REQUEST-ID')));
    }

    #[Test]
    public function requires_in_response_to_or_allow_unsolicited(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('An InResponseTo context (or AllowUnsolicited for IdP-initiated SSO) is required to handle an AuthnResponse');

        $this->handle($this->response(inResponseTo: 'REQUEST-ID'), new ContextList(new Validate($this->makeIdpWithSigning())));
    }

    #[Test]
    public function allow_unsolicited_accepts_idp_initiated_responses_only(): void
    {
        $context = new ContextList(new Validate($this->makeIdpWithSigning()), new AllowUnsolicited());

        $this->assertTrue($this->handle($this->response(), $context)->isSuccess());

        // A response that answers a request this endpoint does not know is not unsolicited.
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Response does not answer the expected request');
        $this->handle($this->response(inResponseTo: 'SOME-REQUEST'), $context);
    }

    #[Test]
    public function an_endpoint_can_accept_both_its_request_and_idp_initiated_responses(): void
    {
        $context = new ContextList(new Validate($this->makeIdpWithSigning()), new InResponseTo('REQUEST-ID'), new AllowUnsolicited());

        $this->assertTrue($this->handle($this->response(inResponseTo: 'REQUEST-ID'), $context)->isSuccess());
        $this->assertTrue($this->handle($this->response(), $context)->isSuccess());
    }

    #[Test]
    public function rejects_a_subject_confirmation_answering_another_request(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Assertion has no valid bearer subject confirmation for this service provider');

        $response = $this->response(signResponse: false);
        foreach ($response->getFirstAssertion()?->getSubject()?->getBearerConfirmations() ?? [] as $confirmation) {
            $confirmation->getSubjectConfirmationData()?->setInResponseTo('OTHER-REQUEST');
        }

        $this->handle($this->sign($response));
    }

    #[Test]
    public function rejects_a_replayed_assertion(): void
    {
        $context = new ContextList(new Validate($this->makeIdpWithSigning()), new AllowUnsolicited(), new ReplayStore(new IdArrayStore()));
        $response = $this->response();

        $this->handle($response, $context);

        $this->expectException(SamlException::class);
        $this->expectExceptionMessageMatches('/Assertion "[^"]+" has already been used/');
        $this->handle($response, $context);
    }

    #[Test]
    public function returns_the_status_of_an_unsigned_error_response(): void
    {
        $response = (new Response())
            ->setID(Helper::generateID())
            ->setIssueInstant(new DateTime())
            ->setIssuer(new Issuer(self::IDP))
            ->setDestination(self::ACS)
            ->setStatus(new LightSamlStatus(new StatusCode(SamlConstants::STATUS_REQUESTER)));

        $message = $this->handle($response);

        $this->assertFalse($message->isSuccess());
        $this->assertEquals(Status::REQUESTER, $message->status);
        $this->assertNull($message->nameId);
    }

    #[Test]
    public function accepts_assertions_signed_with_the_second_certificate_of_the_issuer(): void
    {
        $message = $this->handle(
            $this->response(signResponse: false, signAssertions: true),
            new ContextList(new Validate($this->makeIdpWithKeyRollover()), new AllowUnsolicited()),
        );

        $this->assertTrue($message->isSuccess());
    }

    #[Test]
    public function rejects_a_successful_response_without_assertion(): void
    {
        $this->expectException(SamlException::class);
        $this->expectExceptionMessage('Response contains no assertion');

        $response = (new Response())
            ->setID(Helper::generateID())
            ->setIssueInstant(new DateTime())
            ->setIssuer(new Issuer(self::IDP))
            ->setStatus(new LightSamlStatus(new StatusCode(SamlConstants::STATUS_SUCCESS)));

        $this->handle($this->sign($response));
    }

    private function handle(Response $response, ?ContextList $context = null): AuthnResponse
    {
        $serializationContext = new SerializationContext();
        $response->serialize($serializationContext->getDocument(), $serializationContext);
        $xml = (string) $serializationContext->getDocument()->saveXML();

        return $this->makeSpWrapper($this->makeSpWithPostAcs())->handleAuthnResponse(
            $this->makePostRequest('/acs', ['SAMLResponse' => base64_encode($xml)]),
            $context ?? new ContextList(new Validate($this->makeIdpWithSigning()), new AllowUnsolicited()),
        );
    }

    private function response(
        bool $signResponse = true,
        bool $signAssertions = false,
        ?string $audience = self::SP,
        ?int $notBefore = null,
        ?int $notOnOrAfter = null,
        ?int $confirmationNotOnOrAfter = null,
        string $recipient = self::ACS,
        string $destination = self::ACS,
        string $responseIssuer = self::IDP,
        string $assertionIssuer = self::IDP,
        ?string $inResponseTo = null,
    ): Response {
        $response = (new Response())
            ->setID(Helper::generateID())
            ->setIssueInstant(new DateTime())
            ->setIssuer(new Issuer($responseIssuer))
            ->setDestination($destination)
            ->setStatus(new LightSamlStatus(new StatusCode(SamlConstants::STATUS_SUCCESS)));

        if ($inResponseTo !== null) {
            $response->setInResponseTo($inResponseTo);
        }

        $assertion = $this->assertion(
            'user@example.com',
            $audience,
            $notBefore ?? time(),
            $notOnOrAfter ?? time() + 300,
            $confirmationNotOnOrAfter ?? time() + 300,
            $recipient,
            $assertionIssuer,
            $inResponseTo,
        );

        if ($signAssertions) {
            $assertion->setSignature($this->signatureWriter());
        }

        $response->addAssertion($assertion);

        return $signResponse ? $this->sign($response) : $response;
    }

    private function assertion(
        string $nameId,
        ?string $audience = self::SP,
        ?int $notBefore = null,
        ?int $notOnOrAfter = null,
        ?int $confirmationNotOnOrAfter = null,
        string $recipient = self::ACS,
        string $issuer = self::IDP,
        ?string $inResponseTo = null,
    ): Assertion {
        $conditions = (new Conditions())
            ->setNotBefore($notBefore ?? time())
            ->setNotOnOrAfter($notOnOrAfter ?? time() + 300);
        if ($audience !== null) {
            $conditions->addItem(new AudienceRestriction([$audience]));
        }

        $confirmationData = (new SubjectConfirmationData())
            ->setRecipient($recipient)
            ->setNotOnOrAfter($confirmationNotOnOrAfter ?? time() + 300);
        if ($inResponseTo !== null) {
            $confirmationData->setInResponseTo($inResponseTo);
        }

        return (new Assertion())
            ->setId(Helper::generateID())
            ->setIssueInstant(new DateTime())
            ->setIssuer(new Issuer($issuer))
            ->setSubject(
                (new Subject())
                    ->setNameID(new NameID($nameId, SamlConstants::NAME_ID_FORMAT_EMAIL))
                    ->addSubjectConfirmation(
                        (new SubjectConfirmation())
                            ->setMethod(SamlConstants::CONFIRMATION_METHOD_BEARER)
                            ->setSubjectConfirmationData($confirmationData)
                    )
            )
            ->setConditions($conditions)
            ->addItem(
                (new AuthnStatement())
                    ->setAuthnInstant(time())
                    ->setAuthnContext((new AuthnContext())->setAuthnContextClassRef(SamlConstants::AUTHN_CONTEXT_UNSPECIFIED))
            );
    }

    private function sign(Response $response): Response
    {
        $response->setSignature($this->signatureWriter());

        return $response;
    }

    private function signatureWriter(): SignatureWriter
    {
        return new SignatureWriter(
            (new X509Certificate())->loadPem((string) file_get_contents(__DIR__ . '/fixtures/signing_cert.pem')),
            KeyHelper::createPrivateKey((string) file_get_contents(__DIR__ . '/fixtures/signing_key.pem'), '', false, XMLSecurityKey::RSA_SHA256),
        );
    }
}
