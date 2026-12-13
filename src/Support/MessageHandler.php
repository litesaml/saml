<?php

namespace Litesaml\Support;

use DOMElement;
use Exception;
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

        return $message;
    }

    /**
     * Validates the signature of a received message against the issuer's signing certificate.
     *
     * Operates on the live LightSAML message so both bindings are covered: the detached
     * SignatureStringReader (HTTP-Redirect) and the enveloped SignatureXmlReader (HTTP-POST).
     * Delegating to the reader's own validate() is essential for POST — it runs LightSAML's XML
     * Signature Wrapping defense, which a flattened value/algorithm/data representation cannot express.
     */
    public function validateSignature(SamlMessage $message, Entity $issuer): bool
    {
        if (!$issuer->signing) {
            return false;
        }

        $signatureReader = $message->getSignature();

        if (!$signatureReader instanceof AbstractSignatureReader) {
            return false;
        }

        try {
            $key = KeyHelper::createPublicKey(
                (new X509Certificate())->loadPem($issuer->signing->publicKey->toPem())
            );

            if (!$signatureReader->validate($key)) {
                return false;
            }
        } catch (Exception) {
            return false;
        }

        if ($signatureReader instanceof SignatureXmlReader && !$this->signatureCoversDocumentRoot($signatureReader)) {
            return false;
        }

        return true;
    }

    /**
     * Validates the signature carried by an assertion (enveloped in the assertion element) against
     * the issuer's signing certificate. lightsaml's SignatureXmlReader enforces that the signature
     * has a single Reference to the enclosing element, so a valid signature covers this assertion.
     */
    public function validateAssertionSignature(Assertion $assertion, Entity $issuer): bool
    {
        $signatureReader = $assertion->getSignature();

        if (!$issuer->signing || !$signatureReader instanceof SignatureXmlReader) {
            return false;
        }

        try {
            $key = KeyHelper::createPublicKey(
                (new X509Certificate())->loadPem($issuer->signing->publicKey->toPem())
            );

            return $signatureReader->validate($key);
        } catch (Exception) {
            return false;
        }
    }

    /**
     * xmlseclibs resolves a Reference URI by searching the whole document for a matching ID
     * attribute, regardless of nesting. A cryptographically valid signature can therefore cover a
     * genuine copy buried elsewhere in the document while this wrapper builds the message from a
     * forged root element (XML Signature Wrapping). This wrapper only ever signs and validates
     * whole protocol messages (never an embedded Assertion), so requiring the signature to cover
     * the document's root element - the node the message was actually deserialized from - is a
     * safe invariant here.
     */
    private function signatureCoversDocumentRoot(SignatureXmlReader $signatureReader): bool
    {
        $documentElement = $signatureReader->getSignature()->sigNode->ownerDocument?->documentElement;

        if (!$documentElement instanceof DOMElement) {
            return false;
        }

        foreach ($signatureReader->getSignature()->getValidatedNodes() as $node) {
            if ($node instanceof DOMElement && $node->isSameNode($documentElement)) {
                return true;
            }
        }

        return false;
    }
}
