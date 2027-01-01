<?php

namespace Litesaml\Support;

use DOMElement;
use Exception;
use LightSaml\Credential\KeyHelper;
use LightSaml\Credential\X509Certificate;
use LightSaml\Model\XmlDSig\AbstractSignatureReader;
use LightSaml\Model\XmlDSig\SignatureXmlReader;
use Litesaml\Models\Descriptors\Certificate;

/**
 * @internal
 */
final class SignatureVerifier
{
    /**
     * Whether one of the certificates verifies the signature. Trying several certificates lets a
     * party roll its key over: it publishes the old and the new one for a while.
     *
     * @param Certificate[] $certificates
     */
    public static function verify(AbstractSignatureReader $reader, array $certificates): bool
    {
        foreach ($certificates as $certificate) {
            try {
                $key = KeyHelper::createPublicKey(
                    (new X509Certificate())->loadPem($certificate->publicKey->toPem())
                );

                if ($reader->validate($key)) {
                    return true;
                }
            } catch (Exception) {
                continue;
            }
        }

        return false;
    }

    /**
     * xmlseclibs resolves a Reference URI by searching the whole document for a matching ID
     * attribute, regardless of nesting. A cryptographically valid signature can therefore cover a
     * genuine copy buried elsewhere in the document while the content is read from a forged root
     * element (XML Signature Wrapping). Requires the signature to cover the root element.
     */
    public static function coversDocumentRoot(SignatureXmlReader $reader): bool
    {
        $documentElement = $reader->getSignature()->sigNode->ownerDocument?->documentElement;

        if (!$documentElement instanceof DOMElement) {
            return false;
        }

        foreach ($reader->getSignature()->getValidatedNodes() as $node) {
            if ($node instanceof DOMElement && $node->isSameNode($documentElement)) {
                return true;
            }
        }

        return false;
    }
}
