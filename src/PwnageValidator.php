<?php

namespace Esolitos\PwnedPasswords;


use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\ClientException;

class PwnageValidator implements PwnageValidatorInterface {

  const PWNED_PASS_ENDPOINT = 'https://api.pwnedpasswords.com/range/';

  /** @var \GuzzleHttp\ClientInterface  */
  protected $httpClient;

  /** @var array */
  protected $httpOptions;

  public function __construct() {
    $this->httpClient = new Client();

    $this->httpOptions = [
      'timeout'     => 2,
      'headers'     => [
        'User-Agent' => 'esolitos/pwnedpassword library - https://packagist.org/packages/esolitos/pwnedpasswords',
        'Add-Padding' => 'true',
      ],
    ];
  }

  /**
   * Overrides default http client
   *
   * @param \GuzzleHttp\ClientInterface $client
   *
   * @return $this
   */
  public function withHttpClient(ClientInterface $client) {
    $this->httpClient = $client;

    return $this;
  }

  public function getPasswordPwnage(string $plaintext_password): int {
    $pwnageLevel = 0;
    // Calculate sha1 and get prefix for it.
    $hashedPassword = $this->getUpperHash($plaintext_password);
    $hashPrefix = $this->getHashPrefixFromHash($hashedPassword);

    // Fetch all partial matches
    $allPartialMatches = $this->fetchPossibleMatches($hashPrefix);
    foreach ($allPartialMatches as $partialMatch) {
      // Split the partial hash match and the match count
      list($testHash, $marchesCount) = explode(':', $partialMatch);

      if ($hashedPassword === "{$hashPrefix}{$testHash}") {
        $pwnageLevel = $marchesCount;
        break;
      }
    }

    return $pwnageLevel;
  }

  /**
   * Generates the UPPERCASE sha1 hash of a given plaintext password.
   *
   * @param string $plaintext_password
   *
   * @return string
   */
  protected function getUpperHash(string $plaintext_password): string {
    return strtoupper(
      hash('sha1', $plaintext_password)
    );
  }

  /**
   * Returns the prefix of a hashed password.
   *
   * @param string $hash
   *
   * @return string
   *   Hash prefix of 5 char length
   */
  protected function getHashPrefixFromHash(string $hash): string {
    return substr($hash, 0, 5);
  }


  /**
   * Queries PwnedPasswords.com service and splits the answer in lines.
   *
   * @param string $hash_prefix
   *  Hashed password prefix, as returned by ::getUpperHash and ::getHashPrefixFromHash
   *
   * @return string[]
   *   All possible matches and results, separated by a column.
   */
  protected function fetchPossibleMatches(string $hash_prefix): array {
    $possible_matches = [];
    $uri = self::PWNED_PASS_ENDPOINT.$hash_prefix;

    if (!preg_match('/^[0-9A-F]{5}$/i', $hash_prefix)) {
      throw new \InvalidArgumentException("Provided hash prefix is not valid: {$hash_prefix}");
    }

    try {
      $response = $this->httpClient->get($uri, $this->httpOptions);

      if ($response->getStatusCode() != 200) {
        throw new \UnexpectedValueException('Unexpected response from Pwned Passwords API');
      }

      $body = $response->getBody();
      if (!$body->isReadable()) {
        throw new \UnexpectedValueException('Unreadable response from Pwned Passwords API');
      }

      // Split the answer on new-line characters.
      $possible_matches = preg_split('/\\r\\n|\\r|\\n/', $body->getContents(), -1, PREG_SPLIT_NO_EMPTY);
      if (!$possible_matches) {
        throw new \UnexpectedValueException('Empty response from Pwned Passwords API');
      }
      if (count($possible_matches) < 800) {
        throw new \UnexpectedValueException('Incomplete response from Pwned Passwords API');
      }
      foreach ($possible_matches as $match) {
        if (!preg_match('/^[0-9A-F]{35}:[0-9]+$/', $match)) {
          throw new \UnexpectedValueException('Invalid response from Pwned Passwords API');
        }
      }
    } catch (ClientException $exception) {
      if ($exception->getCode() == 400) {
        // 400 Error denotes an invalid prefix
        throw new \InvalidArgumentException("Server denoted an invalid hash prefix: {$hash_prefix}");
      }
      else {
        // Forward it if it's not an "expectable" exception.
        throw $exception;
      }
    }

    return $possible_matches;
  }
}
