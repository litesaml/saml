<?php

namespace Litesaml;

use DateTime;
use Exception;
use LightSaml\Context\Model\DeserializationContext;
use LightSaml\Context\Model\SerializationContext;
use LightSaml\Credential\KeyHelper;
use LightSaml\Credential\X509Certificate;
use LightSaml\Helper;
use LightSaml\Model\Assertion\EncryptedAssertionReader;
use LightSaml\Model\Assertion\Issuer;
use LightSaml\Model\Assertion\NameID as LightSamlNameID;
use LightSaml\Model\Metadata\AssertionConsumerService;
use LightSaml\Model\Metadata\EntityDescriptor;
use LightSaml\Model\Metadata\KeyDescriptor;
use LightSaml\Model\Metadata\SingleLogoutService;
use LightSaml\Model\Metadata\SpSsoDescriptor;
use LightSaml\Model\Protocol as LightSaml;
use LightSaml\Model\Protocol\AuthnRequest as LightSamlAuthnRequest;
use LightSaml\Model\Protocol\LogoutRequest as LightSamlLogoutRequest;
use LightSaml\Model\Protocol\LogoutResponse as LightSamlLogoutResponse;
use LightSaml\Model\Protocol\NameIDPolicy;
use LightSaml\Model\Protocol\Status as LightSamlStatus;
use LightSaml\Model\Protocol\StatusCode;
use LightSaml\SamlConstants;
use Litesaml\Enums\Status;
use Litesaml\Exceptions\SamlException;
use Litesaml\Models\Descriptors\Entity;
use Litesaml\Models\Descriptors\Idp;
use Litesaml\Models\Descriptors\Sp;
use Litesaml\Models\Messages\AuthnRequest;
use Litesaml\Models\Messages\AuthnResponse;
use Litesaml\Models\Messages\Context\Attribute;
use Litesaml\Models\Messages\Context\ContextList;
use Litesaml\Models\Messages\Context\InResponseTo;
use Litesaml\Models\Messages\Context\NameId;
use Litesaml\Models\Messages\Context\NameIdPolicyFormat;
use Litesaml\Models\Messages\Context\RelayState;
use Litesaml\Models\Messages\Context\RequestId;
use Litesaml\Models\Messages\Context\SessionIndex;
use Litesaml\Models\Messages\LogoutRequest;
use Litesaml\Models\Messages\LogoutResponse;
use Litesaml\Support\MessageHandler;
use Litesaml\Support\MessageValidator;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use RobRichards\XMLSecLibs\XMLSecurityKey;

class ServiceProviderWrapper
{
    private MessageValidator $validator;

    public function __construct(
        private Sp $sp,
        private MessageHandler $messageHandler,
    ) {
        $this->validator = new MessageValidator($messageHandler);
    }

    public function generateMetadata(): string
    {
        $spSsoDescriptor = new SpSsoDescriptor();

        foreach ($this->sp->signingCertificates() as $certificate) {
            $cert = (new X509Certificate())->loadPem($certificate->publicKey->toPem());
            $spSsoDescriptor->addKeyDescriptor(new KeyDescriptor(KeyDescriptor::USE_SIGNING, $cert));
        }

        if ($this->sp->encryption) {
            $cert = (new X509Certificate())->loadPem($this->sp->encryption->publicKey->toPem());
            $spSsoDescriptor->addKeyDescriptor(new KeyDescriptor(KeyDescriptor::USE_ENCRYPTION, $cert));
        }

        $spSsoDescriptor->addAssertionConsumerService(
            (new AssertionConsumerService())
                ->setBinding($this->sp->acs->getBinding())
                ->setLocation($this->sp->acs->location)
        );

        if ($this->sp->slo !== null) {
            $spSsoDescriptor->addSingleLogoutService(
                (new SingleLogoutService())
                    ->setBinding($this->sp->slo->getBinding())
                    ->setLocation($this->sp->slo->location)
            );
        }

        foreach ($this->sp->nameIdFormats as $nameIdFormat) {
            $spSsoDescriptor->addNameIDFormat($nameIdFormat);
        }

        $entityDescriptor = (new EntityDescriptor($this->sp->entityId))
            ->addItem($spSsoDescriptor);

        $serializationContext = new SerializationContext();
        $entityDescriptor->serialize($serializationContext->getDocument(), $serializationContext);

        return (string) $serializationContext->getDocument()->saveXML();
    }

    public function sendAuthnRequest(Idp $recipient, ContextList $context = new ContextList()): ResponseInterface
    {
        $relayState = $context->first(RelayState::class)?->value;
        $nameIdPolicyFormat = $context->first(NameIdPolicyFormat::class)?->value;

        $authnRequest = (new LightSamlAuthnRequest())
            ->setAssertionConsumerServiceURL($this->sp->acs->location)
            ->setProtocolBinding($this->sp->acs->getBinding())
            ->setID($context->first(RequestId::class)?->value ?? Helper::generateID())
            ->setIssueInstant(new DateTime())
            ->setDestination($recipient->sso->location)
            ->setIssuer(new Issuer($this->sp->entityId))
            ->setRelayState($relayState);

        if ($nameIdPolicyFormat !== null) {
            $authnRequest->setNameIDPolicy(new NameIDPolicy($nameIdPolicyFormat));
        }

        return $this->messageHandler->send($authnRequest, $this->sp, $recipient->sso);
    }

    /**
     * The response is only returned once it has passed every check: signature (on the response or on
     * every assertion), issuer, destination, InResponseTo (when given), and for each assertion the
     * bearer subject confirmation, the validity window, the audience and the replay store (when given).
     *
     * Required context: Validate (the trusted IdP). Recommended: InResponseTo (the RequestId of the
     * AuthnRequest you sent) and ReplayStore.
     */
    public function handleAuthnResponse(ServerRequestInterface $request, ContextList $context = new ContextList()): AuthnResponse
    {
        $message = $this->messageHandler->unpack($request);

        if (!$message instanceof LightSaml\Response) {
            throw new SamlException('Wrong request received');
        }

        $this->validator->requireValidate($context);

        $plainAssertions = $message->getAllAssertions();
        $decryptedAssertions = [];

        foreach ($message->getAllEncryptedAssertions() as $encryptedAssertion) {
            if (!$encryptedAssertion instanceof EncryptedAssertionReader) {
                continue;
            }

            if ($this->sp->encryption === null || $this->sp->encryption->privateKey === null) {
                throw new SamlException('No encryption certificate configured to decrypt assertion');
            }

            $key = KeyHelper::createPrivateKey(
                $this->sp->encryption->privateKey->toPem(),
                $this->sp->encryption->privateKey->passphrase,
                type: XMLSecurityKey::RSA_OAEP_MGF1P,
            );

            // The key transport algorithm is taken from the incoming XML, not from $key. Since
            // xmlseclibs 4 an RSA-1.5 encrypted key is rejected here by default (Bleichenbacher).
            try {
                $decryptedAssertions[] = $encryptedAssertion->decryptAssertion($key, new DeserializationContext());
            } catch (Exception $e) {
                throw new SamlException('Failed to decrypt assertion: ' . $e->getMessage(), previous: $e);
            }
        }

        $this->validator->validateAuthnResponse($message, [...$plainAssertions, ...$decryptedAssertions], $this->sp, $context);

        $attributes = [];
        $nameId = null;
        $sessionIndex = null;

        foreach ([[$plainAssertions, false], [$decryptedAssertions, true]] as [$assertions, $encrypted]) {
            foreach ($assertions as $assertion) {
                if ($nameId === null) {
                    $subjectNameId = $assertion->getSubject()?->getNameID();
                    $nameId = $subjectNameId !== null ? new NameId($subjectNameId->getValue(), $subjectNameId->getFormat()) : null;
                }

                if ($sessionIndex === null) {
                    $sessionIndex = $assertion->getFirstAuthnStatement()?->getSessionIndex();
                }

                foreach ($assertion->getAllAttributeStatements() as $attributeStatement) {
                    foreach ($attributeStatement->getAllAttributes() as $attribute) {
                        $attributes[] = new Attribute(
                            name: $attribute->getName(),
                            values: $attribute->getAllAttributeValues() ?? [],
                            encrypted: $encrypted,
                        );
                    }
                }
            }
        }

        $statusUrn = $message->getStatus()?->getStatusCode()?->getValue();

        return new AuthnResponse(
            id: $message->getID(),
            issuer: $message->getIssuer()?->getValue() ?? $this->validator->requireValidate($context)->issuer->entityId,
            attributes: $attributes,
            status: $statusUrn !== null ? Status::fromUrn($statusUrn) : null,
            nameId: $nameId,
            inResponseTo: $message->getInResponseTo(),
            sessionIndex: $sessionIndex,
            relayState: $message->getRelayState(),
        );
    }

    public function handleAuthnRequest(ServerRequestInterface $request, ContextList $context = new ContextList()): AuthnRequest
    {
        $message = $this->messageHandler->unpack($request);

        if (!$message instanceof LightSamlAuthnRequest) {
            throw new SamlException('Wrong request received');
        }

        $this->validator->validateAuthnRequestIfRequested($message, null, $context);

        return new AuthnRequest(
            id: $message->getID(),
            issuer: $message->getIssuer()?->getValue() ?? throw new SamlException('Request has no Issuer'),
            relayState: $message->getRelayState(),
            nameIdPolicyFormat: $message->getNameIDPolicy()?->getFormat(),
        );
    }

    public function sendLogoutRequest(Entity $recipient, ContextList $context = new ContextList()): ResponseInterface
    {
        if ($recipient->slo === null) {
            throw new SamlException('Recipient is not configured for SLO');
        }

        $nameId = $context->required(NameId::class, 'A NameId is required to send a LogoutRequest');
        $relayState = $context->first(RelayState::class)?->value;
        $sessionIndex = $context->first(SessionIndex::class)?->value;

        $logoutRequest = (new LightSamlLogoutRequest())
            ->setID($context->first(RequestId::class)?->value ?? Helper::generateID())
            ->setIssueInstant(new DateTime())
            ->setDestination($recipient->slo->location)
            ->setIssuer(new Issuer($this->sp->entityId))
            ->setNameID(new LightSamlNameID($nameId->value, $nameId->format))
            ->setSessionIndex($sessionIndex)
            ->setRelayState($relayState);

        return $this->messageHandler->send($logoutRequest, $this->sp, $recipient->slo);
    }

    public function sendLogoutResponse(Entity $recipient, ContextList $context = new ContextList()): ResponseInterface
    {
        if ($recipient->slo === null) {
            throw new SamlException('Recipient is not configured for SLO');
        }

        $logoutResponse = (new LightSamlLogoutResponse())
            ->setStatus(new LightSamlStatus(new StatusCode(SamlConstants::STATUS_SUCCESS)))
            ->setID(Helper::generateID())
            ->setIssueInstant(new DateTime())
            ->setDestination($recipient->slo->location)
            ->setIssuer(new Issuer($this->sp->entityId));

        $inResponseTo = $context->first(InResponseTo::class)?->value;
        if ($inResponseTo !== null) {
            $logoutResponse->setInResponseTo($inResponseTo);
        }

        return $this->messageHandler->send($logoutResponse, $this->sp, $recipient->slo);
    }

    public function handleLogoutRequest(ServerRequestInterface $request, ContextList $context = new ContextList()): LogoutRequest
    {
        if ($this->sp->slo === null) {
            throw new SamlException('SP is not configured for SLO');
        }

        $message = $this->messageHandler->unpack($request);

        if (!$message instanceof LightSamlLogoutRequest) {
            throw new SamlException('Wrong request received');
        }

        $this->validator->validateLogoutMessage($message, $this->sp->slo, $context);

        return new LogoutRequest(
            id: $message->getID(),
            issuer: (string) $message->getIssuer()?->getValue(),
            nameId: new NameId($message->getNameID()->getValue(), $message->getNameID()->getFormat()),
            sessionIndex: $message->getSessionIndex(),
            relayState: $message->getRelayState(),
        );
    }

    public function handleLogoutResponse(ServerRequestInterface $request, ContextList $context = new ContextList()): LogoutResponse
    {
        if ($this->sp->slo === null) {
            throw new SamlException('SP is not configured for SLO');
        }

        $message = $this->messageHandler->unpack($request);

        if (!$message instanceof LightSamlLogoutResponse) {
            throw new SamlException('Wrong request received');
        }

        $this->validator->validateLogoutMessage($message, $this->sp->slo, $context);

        return new LogoutResponse(
            id: $message->getID(),
            issuer: (string) $message->getIssuer()?->getValue(),
            relayState: $message->getRelayState(),
        );
    }
}
