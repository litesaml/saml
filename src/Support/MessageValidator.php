<?php

namespace Litesaml\Support;

use DateTime;
use LightSaml\Model\Assertion\Assertion;
use LightSaml\Model\Assertion\Conditions;
use LightSaml\Model\Protocol\AuthnRequest;
use LightSaml\Model\Protocol\LogoutRequest;
use LightSaml\Model\Protocol\Response;
use LightSaml\Model\Protocol\SamlMessage;
use LightSaml\Model\Protocol\StatusResponse;
use Litesaml\Exceptions\SamlException;
use Litesaml\Models\Descriptors\Endpoint;
use Litesaml\Models\Descriptors\Entity;
use Litesaml\Models\Descriptors\Sp;
use Litesaml\Models\Messages\Context\AllowUnsolicited;
use Litesaml\Models\Messages\Context\ClockSkew;
use Litesaml\Models\Messages\Context\ContextList;
use Litesaml\Models\Messages\Context\InResponseTo;
use Litesaml\Models\Messages\Context\NameId;
use Litesaml\Models\Messages\Context\ReplayStore;
use Litesaml\Models\Messages\Context\Validate;

/**
 * Checks a received message before its content is returned to the application: signature, issuer,
 * destination, InResponseTo and, for an AuthnResponse, the assertions (bearer subject confirmation,
 * validity window, audience, replay).
 */
final class MessageValidator
{
    public function __construct(
        private MessageHandler $messageHandler,
    ) {
    }

    public function requireValidate(ContextList $context): Validate
    {
        return $context->required(
            Validate::class,
            'A Validate context with the trusted issuer is required to handle this message'
        );
    }

    /**
     * @param Assertion[] $assertions the plain and the decrypted assertions of the response
     */
    public function validateAuthnResponse(Response $response, array $assertions, Sp $sp, ContextList $context): void
    {
        $issuer = $this->requireValidate($context)->issuer;
        $expectedRequestId = $context->first(InResponseTo::class)?->value;
        $now = time();
        $skew = $context->first(ClockSkew::class)?->seconds ?? ClockSkew::DEFAULT;

        $this->assertIssuer($response->getIssuer()?->getValue(), $issuer, 'Response', required: false);
        $this->assertDestination($response->getDestination(), $sp->acs);
        $this->assertSolicited($response, $expectedRequestId, $context->first(AllowUnsolicited::class) !== null);

        if (!$response->getStatus()?->isSuccess()) {
            // An error response carries no identity: its status is returned to the application. A
            // signature, when present, must still be valid.
            if ($assertions !== []) {
                throw new SamlException('Unsuccessful response must not contain assertions');
            }
            if ($response->getSignature() !== null && !$this->messageHandler->validateSignature($response, $issuer)) {
                throw new SamlException('Invalid signature');
            }

            return;
        }

        if ($assertions === []) {
            throw new SamlException('Response contains no assertion');
        }

        // Either the whole response is signed, or every assertion carries its own signature.
        if ($response->getSignature() !== null) {
            if (!$this->messageHandler->validateSignature($response, $issuer)) {
                throw new SamlException('Invalid signature');
            }
        } else {
            foreach ($assertions as $assertion) {
                if (!$this->messageHandler->validateAssertionSignature($assertion, $issuer)) {
                    throw new SamlException('Invalid signature');
                }
            }
        }

        // The subject confirmation must answer the same request as the response (none if unsolicited).
        foreach ($assertions as $assertion) {
            $this->validateAssertion($assertion, $issuer, $sp, $response->getInResponseTo(), $now, $skew);
        }

        $this->assertNotReplayed($assertions, $issuer, $context, $now, $skew);
    }

    /**
     * LogoutRequest and LogoutResponse: the signature is mandatory.
     */
    public function validateLogoutMessage(SamlMessage $message, Endpoint $ownSlo, ContextList $context): void
    {
        $issuer = $this->requireValidate($context)->issuer;
        $skew = $context->first(ClockSkew::class)?->seconds ?? ClockSkew::DEFAULT;

        $this->assertIssuer($message->getIssuer()?->getValue(), $issuer, 'Message', required: true);

        if (!$this->messageHandler->validateSignature($message, $issuer)) {
            throw new SamlException('Invalid signature');
        }

        $this->assertDestination($message->getDestination(), $ownSlo);

        if ($message instanceof StatusResponse) {
            $this->assertInResponseTo($message, $context->first(InResponseTo::class)?->value);
        }

        if ($message instanceof LogoutRequest) {
            $notOnOrAfter = $message->getNotOnOrAfterTimestamp();
            if ($notOnOrAfter !== null && $notOnOrAfter <= time() - $skew) {
                throw new SamlException('LogoutRequest has expired');
            }
        }
    }

    /**
     * A LogoutRequest may identify the subject with an EncryptedID or a BaseID, which are not supported.
     */
    public function requireNameId(LogoutRequest $request): NameId
    {
        $nameId = $request->getNameID();
        $value = $nameId?->getValue();

        if ($nameId === null || $value === null || $value === '') {
            throw new SamlException('LogoutRequest has no NameID (EncryptedID and BaseID are not supported)');
        }

        return new NameId($value, $nameId->getFormat());
    }

    /**
     * AuthnRequest: the signature is only checked when a Validate context is given, as many service
     * providers do not sign their requests. The response is sent to the ACS configured for the service
     * provider, never to a URL taken from the request.
     */
    public function validateAuthnRequestIfRequested(AuthnRequest $request, ?Endpoint $ownSso, ContextList $context): void
    {
        $validate = $context->first(Validate::class);
        if ($validate === null) {
            return;
        }

        $this->assertIssuer($request->getIssuer()?->getValue(), $validate->issuer, 'Request', required: true);

        if (!$this->messageHandler->validateSignature($request, $validate->issuer)) {
            throw new SamlException('Invalid signature');
        }

        if ($ownSso !== null) {
            $this->assertDestination($request->getDestination(), $ownSso);
        }
    }

    private function validateAssertion(Assertion $assertion, Entity $issuer, Sp $sp, ?string $responseInResponseTo, int $now, int $skew): void
    {
        if (null === $assertion->getId() || '' === $assertion->getId()) {
            throw new SamlException('Assertion has no ID');
        }

        $this->assertIssuer($assertion->getIssuer()?->getValue(), $issuer, 'Assertion', required: true);
        $this->assertBearerConfirmation($assertion, $sp, $responseInResponseTo, $now, $skew);
        $this->assertConditions($assertion->getConditions(), $sp, $now, $skew);
    }

    /**
     * SAML Profiles 4.1.4.2: a bearer SubjectConfirmation whose data has the ACS as Recipient and a
     * NotOnOrAfter in the future.
     */
    private function assertBearerConfirmation(Assertion $assertion, Sp $sp, ?string $responseInResponseTo, int $now, int $skew): void
    {
        foreach ($assertion->getSubject()?->getBearerConfirmations() ?? [] as $confirmation) {
            $data = $confirmation->getSubjectConfirmationData();
            if ($data === null || $data->getRecipient() !== $sp->acs->location) {
                continue;
            }

            $notOnOrAfter = $data->getNotOnOrAfterTimestamp();
            if ($notOnOrAfter === null || $notOnOrAfter <= $now - $skew) {
                continue;
            }

            $notBefore = $data->getNotBeforeTimestamp();
            if ($notBefore !== null && $notBefore > $now + $skew) {
                continue;
            }

            if ($data->getInResponseTo() !== null && $data->getInResponseTo() !== $responseInResponseTo) {
                continue;
            }

            return;
        }

        throw new SamlException('Assertion has no valid bearer subject confirmation for this service provider');
    }

    private function assertConditions(?Conditions $conditions, Sp $sp, int $now, int $skew): void
    {
        if ($conditions === null) {
            throw new SamlException('Assertion has no Conditions');
        }

        $notBefore = $conditions->getNotBeforeTimestamp();
        if ($notBefore !== null && $notBefore > $now + $skew) {
            throw new SamlException('Assertion is not valid yet');
        }

        $notOnOrAfter = $conditions->getNotOnOrAfterTimestamp();
        if ($notOnOrAfter !== null && $notOnOrAfter <= $now - $skew) {
            throw new SamlException('Assertion has expired');
        }

        $restrictions = $conditions->getAllAudienceRestrictions();
        if ($restrictions === []) {
            throw new SamlException('Assertion has no AudienceRestriction');
        }

        foreach ($restrictions as $restriction) {
            if (!in_array($sp->entityId, $restriction->getAllAudience(), true)) {
                throw new SamlException(sprintf('Assertion audience does not include "%s"', $sp->entityId));
            }
        }
    }

    /**
     * @param Assertion[] $assertions
     */
    private function assertNotReplayed(array $assertions, Entity $issuer, ContextList $context, int $now, int $skew): void
    {
        $store = $context->first(ReplayStore::class)?->store;
        if ($store === null) {
            return;
        }

        foreach ($assertions as $assertion) {
            if ($store->has($issuer->entityId, (string) $assertion->getId())) {
                throw new SamlException(sprintf('Assertion "%s" has already been used', $assertion->getId()));
            }
        }

        foreach ($assertions as $assertion) {
            $store->set($issuer->entityId, (string) $assertion->getId(), $this->expiry($assertion, $now, $skew));
        }
    }

    /**
     * Keep the ID until the assertion can no longer be accepted.
     */
    private function expiry(Assertion $assertion, int $now, int $skew): DateTime
    {
        $times = [$assertion->getConditions()?->getNotOnOrAfterTimestamp() ?? $now];
        foreach ($assertion->getSubject()?->getBearerConfirmations() ?? [] as $confirmation) {
            $times[] = $confirmation->getSubjectConfirmationData()?->getNotOnOrAfterTimestamp() ?? $now;
        }

        return new DateTime('@' . (max($times) + $skew));
    }

    private function assertIssuer(?string $value, Entity $issuer, string $what, bool $required): void
    {
        if ($value === null) {
            if ($required) {
                throw new SamlException(sprintf('%s has no Issuer', $what));
            }

            return;
        }

        if ($value !== $issuer->entityId) {
            throw new SamlException(sprintf('%s issuer "%s" is not the expected issuer "%s"', $what, $value, $issuer->entityId));
        }
    }

    private function assertDestination(?string $destination, Endpoint $expected): void
    {
        if ($destination !== null && $destination !== $expected->location) {
            throw new SamlException(sprintf('Destination "%s" does not match "%s"', $destination, $expected->location));
        }
    }

    /**
     * An AuthnResponse must answer the request the SP sent (InResponseTo context). An unsolicited
     * response (no InResponseTo) is only accepted with AllowUnsolicited.
     */
    private function assertSolicited(Response $response, ?string $expectedRequestId, bool $allowUnsolicited): void
    {
        if ($expectedRequestId === null && !$allowUnsolicited) {
            throw new SamlException('An InResponseTo context (or AllowUnsolicited for IdP-initiated SSO) is required to handle an AuthnResponse');
        }

        $inResponseTo = $response->getInResponseTo();

        if ($inResponseTo === null) {
            if (!$allowUnsolicited) {
                throw new SamlException('Unsolicited response rejected: it answers no request');
            }

            return;
        }

        if ($inResponseTo !== $expectedRequestId) {
            throw new SamlException('Response does not answer the expected request');
        }
    }

    private function assertInResponseTo(StatusResponse $response, ?string $expectedRequestId): void
    {
        if ($expectedRequestId !== null && $response->getInResponseTo() !== $expectedRequestId) {
            throw new SamlException('Response does not answer the expected request');
        }
    }
}
