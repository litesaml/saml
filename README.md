# About Lite Saml

[![Run tests](https://github.com/litesaml/saml/actions/workflows/run_tests.yml/badge.svg)](https://github.com/litesaml/saml/actions/workflows/run_tests.yml)
[![Run quality checks](https://github.com/litesaml/saml/actions/workflows/run_quality_checks.yml/badge.svg)](https://github.com/litesaml/saml/actions/workflows/run_quality_checks.yml)
[![Latest Stable Version](https://poser.pugx.org/litesaml/saml/v/stable)](https://packagist.org/packages/litesaml/saml)

High-level SAML 2.0 PHP library built on top of [litesaml/lightsaml](https://github.com/litesaml/lightsaml).

Provides `ServiceProviderWrapper` and `IdentityProviderWrapper` to handle common SAML flows — authentication requests and responses, logout, and signature validation — using PSR-7 HTTP interfaces.

## Installation

```bash
composer require litesaml/saml
```

## Documentation

https://litesaml.github.io/cookbook

## Support Lifecycle

| Version | PHP | First release | Support | End of life |
|---------|-----|---------------|---------|-------------|
| 7.x | 8.4+ | January 2027 | Features, bug fixes and security fixes | Not planned |
| 6.x | 8.4+ | December 2026 | Bug fixes and security fixes | June 30, 2027 |
| 5.x and earlier | - | - | Unsupported | Ended |

Fixes are only released on the latest version of each line. After its end of life, a line no longer receives any fix, including security fixes: upgrade to 7.x before that date.

## Contributing

Litesaml Saml is an open source project under [MIT License](LICENSE.md) and is [open for contributions](CONTRIBUTING.md).
