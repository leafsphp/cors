<?php

declare(strict_types=1);

if (!method_exists('Leaf\Http\Halt', 'now')) {
    require __DIR__ . '/fixtures/Halt.php';
}

test('a preflight request is answered without exiting the process', function () {
    $_SERVER['REQUEST_METHOD'] = 'OPTIONS';

    expect(fn () => \Leaf\Http\Cors::config())->toThrow(\Leaf\Http\Halt::class);

    $_SERVER['REQUEST_METHOD'] = 'GET';
});
