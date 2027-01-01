<?php

namespace Litesaml\Support;

use LightSaml\Binding\BindingFactory;
use LightSaml\Context\Profile\MessageContext;
use LightSaml\Credential\KeyHelper;
use LightSaml\Credential\X509Certificate;
use LightSaml\Model\Assertion\Assertion;
use LightSaml\Model\Protocol\SamlMessage;
use LightSaml\Model\XmlDSig\AbstractSignatureReader;
use LightSaml\Model\XmlDSig\SignatureWriter;
use LightSaml\Model\XmlDSig\SignatureXmlReader;
use Litesaml\Exceptions\SamlException;
use Litesaml\Models\Descriptors\Endpoint;
use Litesaml\Models\Descriptors\Entity;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;

final class MessageHandler
{
    public function __construct(
        private ResponseFactoryInterface $responseFactory,
        private StreamFactoryInterface $streamFactory,
    ) {
    }

    public function send(
        SamlMessage $message,
        Entity $issuer,
        Endpoint $endpoint,
    ): ResponseInterface {
        $messageContext = new MessageContext();
        $messageContext->setMessage($message);

        $bindingFactory = new BindingFactory(responseFactory: $this->responseFactory, streamFactory: $this->streamFactory);
        $binding = $bindingFactory->create($endpoint->getBinding());

        if ($issuer->signing) {
            $certificate = (new X509Certificate())->loadPem($issuer->signing->publicKey->toPem());
            $privateKey = KeyHelper::createPrivateKey(
                $issuer->signing->privateKey->toPem(),
                $issuer->signing->privateKey->passphrase
            );

            $message->setSignature(new SignatureWriter($certificate, $privateKey));
        }

        return $binding->send($messageContext);
    }

    public function unpack(ServerRequestInterface $request): SamlMessage
    {
        $bindingFactory = new BindingFactory();
        $binding = $bindingFactory->getBindingByRequest($request);

        $messageContext = new MessageContext();
        $binding->receive($request, $messageContext);

        $message = $messageContext->getMessage();

        if (!$message) {
            throw new SamlException('Message not found');
        }

        if (!$message->getID()) {
            throw new SamlException('Message has no ID');
        }

        return $message;
    }

    /**
     * Validates the signature of a received message against the issuer's signing certificates.
     *
     * Operates on the live LightSAML message so both bindings are covered: the detached
     * SignatureStringReader (HTTP-Redirect) and the enveloped SignatureXmlReader (HTTP-POST).
     * Delegating to the reader's own validate() is essential for POST — it runs LightSAML's XML
     * Signature Wrapping defense, which a flattened value/algorithm/data representation cannot express.
     * This wrapper signs and validates whole protocol messages here, so the signature must cover the
     * document's root element, the node the message was deserialized from.
     */
    public function validateSignature(SamlMessage $message, Entity $issuer): bool
    {
        $signatureReader = $message->getSignature();

        if (!$signatureReader instanceof AbstractSignatureReader) {
            return false;
        }

        if (!SignatureVerifier::verify($signatureReader, $issuer->signingCertificates())) {
            return false;
        }

        if ($signatureReader instanceof SignatureXmlReader && !SignatureVerifier::coversDocumentRoot($signatureReader)) {
            return false;
        }

        return true;
    }

    /**
     * Validates the signature carried by an assertion (enveloped in the assertion element) against
     * the issuer's signing certificates. lightsaml's SignatureXmlReader enforces that the signature
     * has a single Reference to the enclosing element, so a valid signature covers this assertion.
     */
    public function validateAssertionSignature(Assertion $assertion, Entity $issuer): bool
    {
        $signatureReader = $assertion->getSignature();

        if (!$signatureReader instanceof SignatureXmlReader) {
            return false;
        }

        return SignatureVerifier::verify($signatureReader, $issuer->signingCertificates());
    }
}
