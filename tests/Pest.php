<?php

declare(strict_types=1);

function corsIsOriginAllowed($allowedOrigin): bool
{
    $method = new ReflectionMethod(\Leaf\Http\Cors::class, 'isOriginAllowed');

    return (bool) $method->invoke(null, $allowedOrigin);
}

function corsConfig(): array
{
    $property = new ReflectionProperty(\Leaf\Http\Cors::class, 'config');

    return $property->getValue();
}
