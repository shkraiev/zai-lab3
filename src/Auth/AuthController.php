<?php

namespace Auth;

use Security\InputFilter;
use Security\RateLimiter;
use PDO;
use PDOException;

class AuthController
{
    private const DEV_MODE = true;
    
    private PDO $db;
    private RateLimiter $rateLimiter;
    private string $tokenExpiryMinutes;
    private string $storagePath;

    public function __construct(PDO $db, RateLimiter $rateLimiter, int $tokenExpiryMinutes = 15, string $storagePath = 'storage')
    {
        $this->db = $db;
        $this->rateLimiter = $rateLimiter;
        $this->tokenExpiryMinutes = $tokenExpiryMinutes;
        $this->storagePath = $storagePath;
        
        if (!is_dir($storagePath)) {
            mkdir($storagePath, 0755, true);
        }
    }

    public function enforceHttps(): void
    {
        $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') 
                || (!empty($_SERVER['HTTP_X_FORWARDED_PROTO']) && $_SERVER['HTTP_X_FORWARDED_PROTO'] === 'https')
                || (!empty($_SERVER['HTTP_X_FORWARDED_SSL']) && $_SERVER['HTTP_X_FORWARDED_SSL'] === 'on')
                || (isset($_SERVER['SERVER_PORT']) && $_SERVER['SERVER_PORT'] == 443);
    }

    public function handleLogin(array $postData): array
    {
        $this->enforceHttps();
        
        $rules = [
            'email' => ['type' => 'string', 'maxLength' => 255],
        ];
        
        $filtered = InputFilter::filterArray($postData, $rules);
        
        $password = $postData['password'] ?? null;
        
        if (empty($filtered['email']) || empty($password) || !is_string($password)) {
            return [
                'success' => false,
                'message' => 'Invalid credentials provided.'
            ];
        }
        
        if (strlen($password) > 255) {
            return [
                'success' => false,
                'message' => 'Invalid credentials provided.'
            ];
        }
        
        $login = $filtered['email'];
        
        if ($this->rateLimiter->isLocked($login)) {
            $remaining = $this->rateLimiter->getRemainingLockoutTime($login);
            $minutes = ceil($remaining / 60);
            return [
                'success' => false,
                'message' => "Account temporarily locked. Please try again in {$minutes} minute(s)."
            ];
        }
        
        $user = $this->verifyCredentials($login, $password);
        
        if (!$user) {
            $this->rateLimiter->recordFailure($login);
            $attempts = $this->rateLimiter->getAttemptCount($login);
            $remaining = $this->rateLimiter->getMaxAttempts() - $attempts;
            
            return [
                'success' => false,
                'message' => 'Invalid credentials provided.'
            ];
        }
        
        $email = $user['email'];
        
        $token = $this->generateToken($user['id'], $email);
        
        $this->storeToken($user['id'], $email, $token);
        
        $_SESSION['login_email'] = $email;
        $_SESSION['login_user_id'] = $user['id'];
        
        $result = [
            'success' => true,
            'message' => 'Token sent. Please check your email and enter the token.'
        ];
        
        if (self::DEV_MODE) {
            $result['token'] = $token;
        }
        
        return $result;
    }

    public function handleTokenVerify(array $postData): array
    {
        $this->enforceHttps();
        
        if (empty($_SESSION['login_email']) || empty($_SESSION['login_user_id'])) {
            return [
                'success' => false,
                'message' => 'Please complete login step 1 first.'
            ];
        }
        
        $rules = [
            'token' => ['type' => 'alphanum', 'maxLength' => 32]
        ];
        
        $filtered = InputFilter::filterArray($postData, $rules);
        
        if (empty($filtered['token'])) {
            return [
                'success' => false,
                'message' => 'Invalid token provided.'
            ];
        }
        
        $token = $filtered['token'];
        $email = $_SESSION['login_email'];
        $userId = $_SESSION['login_user_id'];
        
        if (!$this->verifyToken($userId, $email, $token)) {
            return [
                'success' => false,
                'message' => 'Invalid or expired token.'
            ];
        }
        
        $this->completeLogin($userId);
        
        unset($_SESSION['login_email']);
        unset($_SESSION['login_user_id']);
        
        $this->rateLimiter->clearAttempts($email);
        
        return [
            'success' => true,
            'message' => 'Login successful.',
            'redirect' => '?service=dashboard'
        ];
    }

    private function verifyCredentials(string $login, string $password): ?array
    {
        try {
            $stmt = $this->db->prepare("SELECT id, username, email, password_hash FROM users WHERE email = :email OR username = :username LIMIT 1");
            $stmt->execute([
                ':email' => $login,
                ':username' => $login
            ]);
            $user = $stmt->fetch(PDO::FETCH_ASSOC);
            
            if (!$user) {
                return null;
            }
            
            $storedHash = trim($user['password_hash']);
            $calculatedHash = hash('sha256', $password);
            if (!hash_equals($storedHash, $calculatedHash)) {
                return null;
            }
            return $user;
        } catch (PDOException $e) {
            error_log("Database error in verifyCredentials: " . $e->getMessage());
            return null;
        }
    }

    private function generateToken(int $userId, string $email): string
    {
        $data = $userId . '|' . $email . '|' . time();
        return bin2hex(random_bytes(16));
    }

    private function storeToken(int $userId, string $email, string $token): void
    {
        $tokensPath = $this->storagePath . '/tokens.json';
        $tokens = [];
        
        if (file_exists($tokensPath)) {
            $tokens = json_decode(file_get_contents($tokensPath), true) ?? [];
        }
        
        $tokens[$token] = [
            'user_id' => $userId,
            'email' => $email,
            'created_at' => time(),
            'expires_at' => time() + ($this->tokenExpiryMinutes * 60)
        ];
        
        $now = time();
        foreach ($tokens as $key => $tokenData) {
            if (isset($tokenData['expires_at']) && $tokenData['expires_at'] < $now) {
                unset($tokens[$key]);
            }
        }
        
        file_put_contents($tokensPath, json_encode($tokens, JSON_PRETTY_PRINT), LOCK_EX);
    }

    private function verifyToken(int $userId, string $email, string $token): bool
    {
        $tokensPath = $this->storagePath . '/tokens.json';
        
        if (!file_exists($tokensPath)) {
            return false;
        }
        
        $tokens = json_decode(file_get_contents($tokensPath), true);
        
        if (!isset($tokens[$token])) {
            return false;
        }
        
        $tokenData = $tokens[$token];
        
        if (isset($tokenData['expires_at']) && $tokenData['expires_at'] < time()) {
            unset($tokens[$token]);
            file_put_contents($tokensPath, json_encode($tokens, JSON_PRETTY_PRINT), LOCK_EX);
            return false;
        }
        
        $userIdMatch = hash_equals((string)$tokenData['user_id'], (string)$userId);
        $emailMatch = hash_equals($tokenData['email'], $email);
        
        if ($userIdMatch && $emailMatch) {
            unset($tokens[$token]);
            file_put_contents($tokensPath, json_encode($tokens, JSON_PRETTY_PRINT), LOCK_EX);
            return true;
        }
        
        return false;
    }

    private function completeLogin(int $userId): void
    {
        session_regenerate_id(true);
        
        $_SESSION['user_id'] = $userId;
        $_SESSION['logged_in'] = true;
        $_SESSION['login_time'] = time();
    }

    public static function isLoggedIn(): bool
    {
        return isset($_SESSION['logged_in']) && $_SESSION['logged_in'] === true;
    }

    public static function getUserId(): int
    {
        return $_SESSION['user_id'] ?? 0;
    }

    public static function logout(): void
    {
        $_SESSION = [];
        
        if (ini_get("session.use_cookies")) {
            $params = session_get_cookie_params();
            setcookie(session_name(), '', time() - 42000,
                $params["path"], $params["domain"],
                $params["secure"], $params["httponly"]
            );
        }
        
        session_destroy();
    }
}
