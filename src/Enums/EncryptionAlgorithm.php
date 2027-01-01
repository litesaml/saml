<?php

namespace Litesaml\Enums;

use RobRichards\XMLSecLibs\XMLSecurityKey;

/**
 * Algorithms an assertion can be encrypted with. The CBC ones are exposed to padding-oracle attacks:
 * only use them for a service provider that does not support GCM.
 */
enum EncryptionAlgorithm: string
{
    case AES128_GCM = XMLSecurityKey::AES128_GCM;
    case AES256_GCM = XMLSecurityKey::AES256_GCM;
    case AES128_CBC = XMLSecurityKey::AES128_CBC;
    case AES256_CBC = XMLSecurityKey::AES256_CBC;
}
