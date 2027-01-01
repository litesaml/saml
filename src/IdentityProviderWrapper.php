<?php

namespace Litesaml;

use DateTime;
use LightSaml\Context\Model\SerializationContext;
use LightSaml\Credential\X509Certificate;
use LightSaml\Helper;
use LightSaml\Model\Assertion\Assertion;
use LightSaml\Model\Assertion\Attribute as LightSamlAttribute;
use LightSaml\Model\Assertion\AttributeStatement;
use LightSaml\Model\Assertion\AudienceRestriction;
use LightSaml\Model\Assertion\AuthnContext;
use LightSaml\Model\Assertion\AuthnStatement;
use LightSaml\Model\Assertion\Conditions;
use LightSaml\Model\Assertion\EncryptedAssertionWriter;
use LightSaml\Model\Assertion\Issuer;
use LightSaml\Model\Assertion\NameID as LightSamlNameID;
use LightSaml\Model\Assertion\Subject;
use LightSaml\Model\Assertion\SubjectConfirmation;
use LightSaml\Model\Assertion\SubjectConfirmationData;
use LightSaml\Model\Metadata\EntityDescriptor;
use LightSaml\Model\Metadata\IdpSsoDescriptor;
use LightSaml\Model\Metadata\KeyDescriptor;
use LightSaml\Model\Metadata\SingleLogoutService;
use LightSaml\Model\Metadata\SingleSignOnService;
use LightSaml\Model\Protocol\AuthnRequest as LightSamlAuthnRequest;
use LightSaml\Model\Protocol\LogoutRequest as LightSamlLogoutRequest;
use LightSaml\Model\Protocol\LogoutResponse as LightSamlLogoutResponse;
use LightSaml\Model\Protocol\Response as LightSamlAuthnResponse;
use LightSaml\Model\Protocol\Status;
use LightSaml\Model\Protocol\StatusCode;
use LightSaml\SamlConstants;
use Litesaml\Exceptions\SamlException;
use Litesaml\Models\Descriptors\Entity;
use Litesaml\Models\Descriptors\Idp;
use Litesaml\Models\Descriptors\Sp;
use Litesaml\Models\Messages\AuthnRequest;
use Litesaml\Models\Messages\Context\AssertionEncryption;
use Litesaml\Models\Messages\Context\AssertionLifetime;
use Litesaml\Models\Messages\Context\Attribute;
use Litesaml\Models\Messages\Context\ContextList;
use Litesaml\Models\Messages\Context\InResponseTo;
use Litesaml\Models\Messages\Context\NameId;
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

class IdentityProviderWrapper
{
    private MessageValidator $validator;

    public function __construct(
        private Idp $idp,
        private MessageHandler $messageHandler,
    ) {
        $this->validator = new MessageValidator($messageHandler);
    }

    public function generateMetadata(): string
    {
        $idpSsoDescriptor = new IdpSsoDescriptor();

        foreach ($this->idp->signingCertificates() as $certificate) {
            $cert = (new X509Certificate())->loadPem($certificate->publicKey->toPem());
            $idpSsoDescriptor->addKeyDescriptor(new KeyDescriptor(KeyDescriptor::USE_SIGNING, $cert));
        }

        $idpSsoDescriptor->addSingleSignOnService(
            (new SingleSignOnService())
                ->setBinding($this->idp->sso->getBinding())
                ->setLocation($this->idp->sso->location)
        );

        if ($this->idp->slo !== null) {
            $idpSsoDescriptor->addSingleLogoutService(
                (new SingleLogoutService())
                    ->setBinding($this->idp->slo->getBinding())
                    ->setLocation($this->idp->slo->location)
            );
        }

        foreach ($this->idp->nameIdFormats as $nameIdFormat) {
            $idpSsoDescriptor->addNameIDFormat($nameIdFormat);
        }

        $entityDescriptor = (new EntityDescriptor($this->idp->entityId))
            ->addItem($idpSsoDescriptor);

        $serializationContext = new SerializationContext();
        $entityDescriptor->serialize($serializationContext->getDocument(), $serializationContext);

        return (string) $serializationContext->getDocument()->saveXML();
    }

    /**
     * Issues a single assertion for the recipient SP: bearer subject confirmation (Recipient = ACS,
     * NotOnOrAfter, InResponseTo), Conditions (validity window, AudienceRestriction = SP entity ID) and
     * an AuthnStatement. The whole assertion is encrypted when any attribute is marked encrypted.
     *
     * Context: InResponseTo (the ID of the AuthnRequest you answer, see AuthnRequest::$id), NameId,
     * Attribute, SessionIndex, AssertionLifetime, AssertionEncryption.
     */
    public function sendAuthnResponse(Sp $recipient, ContextList $context = new ContextList()): ResponseInterface
    {
        $attributes = $context->all(Attribute::class);
        $nameId = $context->first(NameId::class);
        $inResponseTo = $context->first(InResponseTo::class)?->value;
        $lifetime = $context->first(AssertionLifetime::class)?->seconds ?? AssertionLifetime::DEFAULT;
        $now = time();

        $response = new LightSamlAuthnResponse();

        $response
            ->setStatus(new Status(new StatusCode(SamlConstants::STATUS_SUCCESS)))
            ->setID(Helper::generateID())
            ->setIssueInstant(new DateTime('@' . $now))
            ->setDestination($recipient->acs->location)
            ->setIssuer(new Issuer($this->idp->entityId));

        if ($inResponseTo !== null) {
            $response->setInResponseTo($inResponseTo);
        }

        $subjectConfirmationData = (new SubjectConfirmationData())
            ->setRecipient($recipient->acs->location)
            ->setNotOnOrAfter($now + $lifetime);
        if ($inResponseTo !== null) {
            $subjectConfirmationData->setInResponseTo($inResponseTo);
        }

        $subject = (new Subject())
            ->addSubjectConfirmation(
                (new SubjectConfirmation())
                    ->setMethod(SamlConstants::CONFIRMATION_METHOD_BEARER)
                    ->setSubjectConfirmationData($subjectConfirmationData)
            );

        if ($nameId !== null) {
            $subject->setNameID(new LightSamlNameID($nameId->value, $nameId->format));
        }

        $assertion = (new Assertion())
            ->setId(Helper::generateID())
            ->setIssueInstant(new DateTime('@' . $now))
            ->setIssuer(new Issuer($this->idp->entityId))
            ->setSubject($subject)
            ->setConditions(
                (new Conditions())
                    ->setNotBefore($now)
                    ->setNotOnOrAfter($now + $lifetime)
                    ->addItem(new AudienceRestriction([$recipient->entityId]))
            )
            ->addItem(
                (new AuthnStatement())
                    ->setAuthnInstant($now)
                    ->setSessionIndex($context->first(SessionIndex::class)?->value ?? Helper::generateID())
                    ->setAuthnContext((new AuthnContext())->setAuthnContextClassRef(SamlConstants::AUTHN_CONTEXT_UNSPECIFIED))
            );

        // An AttributeStatement must contain at least one attribute (SAML schema).
        if ($attributes !== []) {
            $attributeStatement = new AttributeStatement();
            foreach ($attributes as $attribute) {
                $lightSamlAttribute = new LightSamlAttribute($attribute->name);
                foreach ($attribute->values as $value) {
                    $lightSamlAttribute->addAttributeValue($value);
                }
                $attributeStatement->addAttribute($lightSamlAttribute);
            }
            $assertion->addItem($attributeStatement);
        }

        $encrypt = array_filter($attributes, fn (Attribute $attribute) => $attribute->encrypted) !== [];

        if (!$encrypt) {
            $response->addAssertion($assertion);
        } else {
            if ($recipient->encryption === null) {
                throw new SamlException('No encryption certificate configured on recipient SP');
            }

            $encKey = new XMLSecurityKey(XMLSecurityKey::RSA_OAEP_MGF1P, ['type' => 'public']);
            $encKey->loadKey($recipient->encryption->publicKey->toPem(), false, true);

            // RSA-OAEP key transport: RSA-1.5 is refused by xmlseclibs on the decrypting side, so never emit it.
            $algorithm = $context->first(AssertionEncryption::class)->algorithm ?? AssertionEncryption::DEFAULT;
            $writer = new EncryptedAssertionWriter($algorithm->value, XMLSecurityKey::RSA_OAEP_MGF1P);
            $writer->encrypt($assertion, $encKey);
            $response->addEncryptedAssertion($writer);
        }

        return $this->messageHandler->send($response, $this->idp, $recipient->acs);
    }

    public function handleAuthnRequest(ServerRequestInterface $request, ContextList $context = new ContextList()): AuthnRequest
    {
        $message = $this->messageHandler->unpack($request);

        if (!$message instanceof LightSamlAuthnRequest) {
            throw new SamlException('Wrong request received');
        }

        $this->validator->validateAuthnRequestIfRequested($message, $this->idp->sso, $context);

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
            ->setIssuer(new Issuer($this->idp->entityId))
            ->setNameID(new LightSamlNameID($nameId->value, $nameId->format))
            ->setSessionIndex($sessionIndex)
            ->setRelayState($relayState);

        return $this->messageHandler->send($logoutRequest, $this->idp, $recipient->slo);
    }

    public function sendLogoutResponse(Entity $recipient, ContextList $context = new ContextList()): ResponseInterface
    {
        if ($recipient->slo === null) {
            throw new SamlException('Recipient is not configured for SLO');
        }

        $logoutResponse = (new LightSamlLogoutResponse())
            ->setStatus(new Status(new StatusCode(SamlConstants::STATUS_SUCCESS)))
            ->setID(Helper::generateID())
            ->setIssueInstant(new DateTime())
            ->setDestination($recipient->slo->location)
            ->setIssuer(new Issuer($this->idp->entityId));

        $inResponseTo = $context->first(InResponseTo::class)?->value;
        if ($inResponseTo !== null) {
            $logoutResponse->setInResponseTo($inResponseTo);
        }

        return $this->messageHandler->send($logoutResponse, $this->idp, $recipient->slo);
    }

    public function handleLogoutRequest(ServerRequestInterface $request, ContextList $context = new ContextList()): LogoutRequest
    {
        if ($this->idp->slo === null) {
            throw new SamlException('IdP is not configured for SLO');
        }

        $message = $this->messageHandler->unpack($request);

        if (!$message instanceof LightSamlLogoutRequest) {
            throw new SamlException('Wrong request received');
        }

        $this->validator->validateLogoutMessage($message, $this->idp->slo, $context);

        return new LogoutRequest(
            id: $message->getID(),
            issuer: (string) $message->getIssuer()?->getValue(),
            nameId: $this->validator->requireNameId($message),
            sessionIndex: $message->getSessionIndex(),
            relayState: $message->getRelayState(),
        );
    }

    public function handleLogoutResponse(ServerRequestInterface $request, ContextList $context = new ContextList()): LogoutResponse
    {
        if ($this->idp->slo === null) {
            throw new SamlException('IdP is not configured for SLO');
        }

        $message = $this->messageHandler->unpack($request);

        if (!$message instanceof LightSamlLogoutResponse) {
            throw new SamlException('Wrong request received');
        }

        $this->validator->validateLogoutMessage($message, $this->idp->slo, $context);

        return new LogoutResponse(
            id: $message->getID(),
            issuer: (string) $message->getIssuer()?->getValue(),
            relayState: $message->getRelayState(),
        );
    }
}
