<?php

declare(strict_types=1);

if (!method_exists('Leaf\Http\Halt', 'now')) {
    require __DIR__ . '/fixtures/Halt.php';
}

if (!class_exists('Leaf\Config')) {
    require __DIR__ . '/fixtures/Config.php';
}

// leafs/http's real Halt only throws inside a worker and exits everywhere else,
// which would end the test run, so these tests switch worker mode on
beforeEach(function () {
    \Leaf\Config::set('worker', true);
});

afterEach(function () {
    \Leaf\Config::set('worker', null);
});

test('a preflight request is answered without exiting the process', function () {
    $_SERVER['REQUEST_METHOD'] = 'OPTIONS';

    expect(fn () => \Leaf\Http\Cors::config())->toThrow(\Leaf\Http\Halt::class);

    $_SERVER['REQUEST_METHOD'] = 'GET';
});
