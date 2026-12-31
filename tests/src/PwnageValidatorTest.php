<?php

namespace Esolitos\PwnedPasswords\Tests;

use GuzzleHttp\Client;
use GuzzleHttp\Exception\ClientException;
use GuzzleHttp\Exception\ServerException;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Esolitos\PwnedPasswords\PwnageValidator;

class PwnageValidatorTest extends TestCase {

  protected $http_client;

  /**
   * @param string $methodName
   *
   * @return \ReflectionMethod
   * @throws \ReflectionException
   */
  protected function getAccessibleMethod(string $methodName) {
    $class = new \ReflectionClass(PwnageValidator::class);
    $method = $class->getMethod($methodName);

    if (!$method->isPublic()) {
      $method->setAccessible(TRUE);
    }

    return $method;
  }

  private static function paddedResponseBody(array $matches, int $total = 800): string {
    $padding = [];
    for ($i = 0; $i < $total - count($matches); $i++) {
      $padding[] = sprintf('%035X:0', $i);
    }
    return implode("\r\n", array_merge($matches, $padding))."\r\n";
  }

  public function testGetPasswordPwnage() {
    $history = [];
    $guzzle_mock = new MockHandler([
      new Response(200, [], self::paddedResponseBody(['7F92416211DE9EBB963FF4CE28125932878:3'])),
      new Response(200, [], self::paddedResponseBody(['00B79B07EC9EC91C81ED5FA906AC7FA2411:3'])),
    ]);
    $guzzle_stack = HandlerStack::create($guzzle_mock);
    $guzzle_stack->push(Middleware::history($history));
    $validator = (new PwnageValidator())->withHttpClient(new Client(['handler' => $guzzle_stack]));

    $this->assertSame(3, $validator->getPasswordPwnage('foobar'));
    $this->assertSame(0, $validator->getPasswordPwnage('foobar'));
    $this->assertSame('true', $history[0]['request']->getHeaderLine('Add-Padding'));
  }

  /**
   * @param string $hashed_password
   * @param array $expected_matches
   */
  #[DataProvider('possibleHashMatchesProvider')]
  public function testFetchPossibleMatches(string $hashed_password, array $expected_matches, bool $is_valid = TRUE) {
    $guzzle_mock = new MockHandler([
      new Response(200, ['content-type'=>'text/plain; charset=utf-8'], self::paddedResponseBody($expected_matches))
    ]);
    $guzzle_stack = HandlerStack::create($guzzle_mock);
    $mock_client = new Client(['handler' => $guzzle_stack]);

    $pwnageValidator = new PwnageValidator();
    $pwnageValidator->withHttpClient($mock_client);
    $fetchPossibleMatchesMethod = $this->getAccessibleMethod('fetchPossibleMatches');

    if (!$is_valid) {
      $this->expectException(\InvalidArgumentException::class);
      $this->expectExceptionMessage("Provided hash prefix is not valid: {$hashed_password}");
    }
    $returned_matches = $fetchPossibleMatchesMethod->invoke($pwnageValidator, $hashed_password);

    $this->assertEquals($expected_matches, array_slice($returned_matches, 0, count($expected_matches)));
    $this->assertCount(800, $returned_matches);
  }

  public function testFetchPossibleMatchesSuccess() {
    $guzzle_mock = new MockHandler([
      new Response(200, ['content-type' => 'text/plain; charset=utf-8'], self::paddedResponseBody(['6F273C1493539AC19103C4FD0B9521FE95A:1'])),
    ]);
    $guzzle_stack = HandlerStack::create($guzzle_mock);
    $mock_client = new Client(['handler' => $guzzle_stack]);

    $pwnageValidator = new PwnageValidator();
    $pwnageValidator->withHttpClient($mock_client);
    $fetchPossibleMatchesMethod = $this->getAccessibleMethod('fetchPossibleMatches');

    $returned_matches = $fetchPossibleMatchesMethod->invoke($pwnageValidator, '8843D');
    $this->assertSame('6F273C1493539AC19103C4FD0B9521FE95A:1', $returned_matches[0]);
    $this->assertCount(800, $returned_matches);
  }

  #[DataProvider('unusableResponseProvider')]
  public function testFetchPossibleMatchesRejectsUnusableResponse(Response $response, string $exception, ?string $message = NULL) {
    $guzzle_mock = new MockHandler([$response]);
    $validator = (new PwnageValidator())->withHttpClient(new Client(['handler' => HandlerStack::create($guzzle_mock)]));

    $this->expectException($exception);
    if ($message !== NULL) {
      $this->expectExceptionMessage($message);
    }
    $this->getAccessibleMethod('fetchPossibleMatches')->invoke($validator, '8843D');
  }

  public static function unusableResponseProvider(): array {
    return [
      'not found' => [new Response(404), ClientException::class],
      'unexpected status' => [new Response(204), \UnexpectedValueException::class],
      'empty body' => [new Response(200), \UnexpectedValueException::class],
      'short padded body' => [new Response(200, [], self::paddedResponseBody(['00B79B07EC9EC91C81ED5FA906AC7FA2411:3'], 799)), \UnexpectedValueException::class, 'Incomplete response'],
      'malformed row' => [new Response(200, [], self::paddedResponseBody(['invalid'])), \UnexpectedValueException::class, 'Invalid response'],
      'zero row' => [new Response(200, [], self::paddedResponseBody(['0'])), \UnexpectedValueException::class, 'Invalid response'],
    ];
  }

  /**
   * Test Http error 429: rate limited.
   */
  public function testFetchPossibleMatchesRateLimited() {
    $guzzle_mock = new MockHandler([
      new Response(429, ['Retry-After' => '2'], "Rate limit exceeded, refer to acceptable use of the API: https://haveibeenpwned.com/API/v2#AcceptableUse"),
    ]);
    $guzzle_stack = HandlerStack::create($guzzle_mock);
    $mock_client = new Client(['handler' => $guzzle_stack]);

    $pwnageValidator = new PwnageValidator();
    $pwnageValidator->withHttpClient($mock_client);
    $fetchPossibleMatchesMethod = $this->getAccessibleMethod('fetchPossibleMatches');

    $this->expectException(ClientException::class);
    $fetchPossibleMatchesMethod->invoke($pwnageValidator, '8843D');
  }

  /**
   * Test Http error 500: server error.
   */
  public function testFetchPossibleMatchesServerError() {
    $guzzle_mock = new MockHandler([
      new Response(500),
    ]);
    $guzzle_stack = HandlerStack::create($guzzle_mock);
    $mock_client = new Client(['handler' => $guzzle_stack]);

    $pwnageValidator = new PwnageValidator();
    $pwnageValidator->withHttpClient($mock_client);
    $fetchPossibleMatchesMethod = $this->getAccessibleMethod('fetchPossibleMatches');

    $this->expectException(ServerException::class);
    $fetchPossibleMatchesMethod->invoke($pwnageValidator, '8843D');
  }

  /**
   * @param string $plaintext
   * @param string $expected_hash
   *
   * @throws \ReflectionException
   */
  #[DataProvider('plaintextAndHashProvider')]
  public function testGetUpperHash(string $plaintext, string $expected_hash) {
    $pwnageValidator = new PwnageValidator();
    $method = $this->getAccessibleMethod('getUpperHash');

    $result_hash = $method->invoke($pwnageValidator, $plaintext);

    $this->assertEquals($expected_hash, $result_hash);
  }


  /**
   * Provider of plaintext with respective hashes.
   */
  public static function plaintextAndHashProvider() {
    return [
      ['1234', '7110EDA4D09E062AA5E4A390B0A572AC0D2C0220'],
      ['foobar', '8843D7F92416211DE9EBB963FF4CE28125932878'],
      ['lorem ipsum', 'BFB7759A67DAEB65410490B4D98BB9DA7D1EA2CE'],
      ['p@ssword', '36E618512A68721F032470BB0891ADEF3362CFA9'],
    ];
  }


  public static function possibleHashMatchesProvider() {
    return [
      [ // 1234
        '7110E',
        [
          '0035F23D42DD69EB485362349534A15F8C3:2',
        ],
      ],

      [ // foobar
        '8843D',
        [
          '00B79B07EC9EC91C81ED5FA906AC7FA2411:3',
          '0117BA1E09C498E011A336638D1488160B3:1',
        ],
      ],
      [// lorem ipsum
        'BFB77',
        [
          '00DB8801F2BA0BD9F7F5136BB053A2043E7:10',
          '00DB8801F2BA0BD9F7F5136BB053A2043E7:10',
          '00DB8801F2BA0BD9F7F5136BB053A2043E7:10',
        ],
      ],
      [// ??
        '00000',
        [
          '3493F40E6139830004570508980074FBDEF:2',
          '34AD0A9279C77BBCCA6DC899D953755A8D5:2',
          '34B82F4B253D3AF7D26F92DF8C331DFA837:3',
        ],
      ],
      [// non valid hash: not hex
        'HHHHH',
        [],
        false,
      ],
      [// non valid hash: to long
        '123456',
        [],
        false,
      ],
    ];
  }
}
