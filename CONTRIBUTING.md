# Contributing

Welcome and thanks for contributing to this project.  
First, please describe your needs in a new [issue](https://github.com/litesaml/saml/issues).

## How to write code

1. Respect [PSR-1](https://www.php-fig.org/psr/psr-1/) and [PSR-12](https://www.php-fig.org/psr/psr-12/)
2. Test your code
3. Keep changes small for easy review

## How to run tests and quality checks

```shell
docker run --rm -it -w /app -v $PWD:/app webdevops/php:8.4 composer install
docker run --rm -it -w /app -v $PWD:/app webdevops/php:8.4 composer test
docker run --rm -it -w /app -v $PWD:/app webdevops/php:8.4 composer phpcs
docker run --rm -it -w /app -v $PWD:/app webdevops/php:8.4 composer phpstan
```

## Pull request titles

Pull requests are squashed, and their title becomes the commit message used to generate the changelog and the next version number.  
Titles must follow [Conventional Commits](https://www.conventionalcommits.org), e.g. `feat: make SLO optional` or `fix: skip SOAP endpoints`.

For a breaking change, add `!` after the type (`feat!: ...`) and, when merging, describe it in a `BREAKING CHANGE: ...` footer of the squash commit message: this text replaces the title in the changelog.

## How to release (maintainers)

Run the [Release](https://github.com/litesaml/saml/actions/workflows/release.yml) workflow on `master`, or on a maintenance branch such as `6.x`. It computes the version, updates `CHANGELOG.md`, and publishes the tag and the GitHub release.

A maintenance branch only publishes versions of its own line: a breaking change is refused.

Never move or recreate a published tag: Packagist keeps the first version it saw. Publish a new version instead.
