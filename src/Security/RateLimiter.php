<?php

namespace Security;

class RateLimiter
{
    private string $storagePath;
    private int $maxAttempts;
    private int $lockoutMinutes;

    public function __construct(string $storagePath, int $maxAttempts = 5, int $lockoutMinutes = 15)
    {
        $this->storagePath = $storagePath;
        $this->maxAttempts = $maxAttempts;
        $this->lockoutMinutes = $lockoutMinutes;
        
        $dir = dirname($storagePath);
        if (!is_dir($dir)) {
            mkdir($dir, 0755, true);
        }
    }

    public function recordFailure(string $identifier): void
    {
        $data = $this->loadData();
        $key = $this->getKey($identifier);
        
        if (!isset($data[$key])) {
            $data[$key] = [
                'attempts' => 0,
                'locked_until' => null,
                'last_attempt' => null
            ];
        }
        
        $data[$key]['attempts']++;
        $data[$key]['last_attempt'] = time();
        
        if ($data[$key]['attempts'] >= $this->maxAttempts) {
            $data[$key]['locked_until'] = time() + ($this->lockoutMinutes * 60);
        }
        
        $this->saveData($data);
    }

    public function clearAttempts(string $identifier): void
    {
        $data = $this->loadData();
        $key = $this->getKey($identifier);
        
        if (isset($data[$key])) {
            unset($data[$key]);
            $this->saveData($data);
        }
    }

    public function isLocked(string $identifier): bool
    {
        $data = $this->loadData();
        $key = $this->getKey($identifier);
        
        if (!isset($data[$key])) {
            return false;
        }
        
        $entry = $data[$key];
        
        if ($entry['locked_until'] !== null && $entry['locked_until'] > time()) {
            return true;
        }
        
        if ($entry['locked_until'] !== null && $entry['locked_until'] <= time()) {
            unset($data[$key]);
            $this->saveData($data);
        }
        
        return false;
    }

    public function getRemainingLockoutTime(string $identifier): int
    {
        $data = $this->loadData();
        $key = $this->getKey($identifier);
        
        if (!isset($data[$key]) || $data[$key]['locked_until'] === null) {
            return 0;
        }
        
        $remaining = $data[$key]['locked_until'] - time();
        return $remaining > 0 ? $remaining : 0;
    }

    public function getAttemptCount(string $identifier): int
    {
        $data = $this->loadData();
        $key = $this->getKey($identifier);
        
        if (!isset($data[$key])) {
            return 0;
        }
        
        return $data[$key]['attempts'];
    }

    public function getMaxAttempts(): int
    {
        return $this->maxAttempts;
    }

    private function loadData(): array
    {
        if (!file_exists($this->storagePath)) {
            return [];
        }
        
        $content = file_get_contents($this->storagePath);
        $data = json_decode($content, true);
        
        return is_array($data) ? $data : [];
    }

    private function saveData(array $data): void
    {
        $cutoff = time() - (24 * 60 * 60);
        foreach ($data as $key => $entry) {
            if (isset($entry['last_attempt']) && $entry['last_attempt'] < $cutoff) {
                if (!isset($entry['locked_until']) || $entry['locked_until'] < time()) {
                    unset($data[$key]);
                }
            }
        }
        
        file_put_contents($this->storagePath, json_encode($data, JSON_PRETTY_PRINT), LOCK_EX);
    }

    private function getKey(string $identifier): string
    {
        return hash('sha256', $identifier);
    }
}
