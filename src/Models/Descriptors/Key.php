<?php

namespace Litesaml\Models\Descriptors;

abstract readonly class Key
{
    public function __construct(public string $value)
    {
    }

    /** @return array{start: string, end: string} */
    abstract protected function getHeaders(): array;

    public function toPem(): string
    {
        // Already PEM, whatever its type: "PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "RSA PRIVATE KEY"...
        if (str_contains($this->value, '-----BEGIN ')) {
            return $this->value;
        }

        $headers = $this->getHeaders();
        $data = chunk_split($this->value, 64, "\n");

        return $headers['start'] . "\n" . $data . $headers['end'] . "\n";
    }
}
