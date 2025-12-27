<?php

namespace Security;

use PDO;
use PDOException;

class ACL implements iVerifier
{
    private string $storagePath;
    private array $rules;
    private ?PDO $db;
    
    public int $userId = 0;
    public string $userName = '';
    public int $groupId = 0;
    public string $groupName = '';
    public string $serviceName = '';
    public string $action = '';

    public function __construct(string $storagePath, ?PDO $db = null)
    {
        $this->storagePath = $storagePath;
        $this->db = $db;
        $this->rules = $this->loadRules();
        
        $dir = dirname($storagePath);
        if (!is_dir($dir)) {
            mkdir($dir, 0755, true);
        }
    }

    public function check(int $userID, string $serviceName): bool
    {
        if ($userID <= 0) {
            return false;
        }
        
        $userData = $this->getUserData($userID);
        if (!$userData) {
            return false;
        }
        
        $this->userId = $userID;
        $this->userName = $userData['username'] ?? '';
        
        $userGroups = $userData['groups'] ?? [];
        
        if (isset($this->rules['users'][$userID])) {
            $userRules = $this->rules['users'][$userID];
            if (isset($userRules['services'][$serviceName])) {
                return $userRules['services'][$serviceName] === true;
            }
        }
        
        foreach ($userGroups as $groupId) {
            if (isset($this->rules['groups'][$groupId])) {
                $groupRules = $this->rules['groups'][$groupId];
                if (isset($groupRules['services'][$serviceName])) {
                    return $groupRules['services'][$serviceName] === true;
                }
            }
        }
        
        return false;
    }

    public function report(int $userID, string $serviceName): void
    {
    }

    public function whoAmI(): string
    {
        if ($this->userId <= 0) {
            return 'Guest';
        }
        
        $info = "User: {$this->userName} (ID: {$this->userId})";
        
        if ($this->groupId > 0) {
            $info .= ", Group: {$this->groupName} (ID: {$this->groupId})";
        }
        
        if ($this->serviceName) {
            $info .= ", Service: {$this->serviceName}";
        }
        
        if ($this->action) {
            $info .= ", Action: {$this->action}";
        }
        
        return $info;
    }

    public function addToGroup(int $userId, int $groupId): void
    {
        $userData = $this->getUserData($userId);
        if (!$userData) {
            return;
        }
        
        if (!isset($userData['groups'])) {
            $userData['groups'] = [];
        }
        
        if (!in_array($groupId, $userData['groups'])) {
            $userData['groups'][] = $groupId;
            $this->saveUserData($userId, $userData);
        }
    }

    public function remFromGroup(int $userId, int $groupId): void
    {
        $userData = $this->getUserData($userId);
        if (!$userData) {
            return;
        }
        
        if (isset($userData['groups'])) {
            $userData['groups'] = array_values(array_filter($userData['groups'], function($gid) use ($groupId) {
                return $gid !== $groupId;
            }));
            $this->saveUserData($userId, $userData);
        }
    }

    private function loadRules(): array
    {
        if (!file_exists($this->storagePath)) {
            return [
                'users' => [],
                'groups' => []
            ];
        }
        
        $content = file_get_contents($this->storagePath);
        $rules = json_decode($content, true);
        
        return is_array($rules) ? $rules : ['users' => [], 'groups' => []];
    }

    private function saveRules(): void
    {
        file_put_contents($this->storagePath, json_encode($this->rules, JSON_PRETTY_PRINT), LOCK_EX);
    }

    private function getUserData(int $userId): ?array
    {
        if (!$this->db) {
            return null;
        }
        
        try {
            $stmt = $this->db->prepare("SELECT id, username, email FROM users WHERE id = :user_id LIMIT 1");
            $stmt->execute([':user_id' => $userId]);
            $user = $stmt->fetch(PDO::FETCH_ASSOC);
            
            if (!$user) {
                return null;
            }
            
            $userData = [
                'id' => $user['id'],
                'username' => $user['username'],
                'email' => $user['email'],
                'groups' => []
            ];
            
            if (isset($this->rules['users'][$userId]['groups'])) {
                $userData['groups'] = $this->rules['users'][$userId]['groups'];
            }
            
            return $userData;
        } catch (PDOException $e) {
            error_log("Database error in getUserData: " . $e->getMessage());
            return null;
        }
    }

    private function saveUserData(int $userId, array $userData): void
    {
        if (isset($userData['groups'])) {
            if (!isset($this->rules['users'][$userId])) {
                $this->rules['users'][$userId] = ['services' => []];
            }
            $this->rules['users'][$userId]['groups'] = $userData['groups'];
            $this->saveRules();
        }
    }

    public function addUserPermission(int $userId, string $serviceName, bool $allowed = true): void
    {
        if (!isset($this->rules['users'][$userId])) {
            $this->rules['users'][$userId] = ['services' => []];
        }
        
        $this->rules['users'][$userId]['services'][$serviceName] = $allowed;
        $this->saveRules();
    }

    public function addGroupPermission(int $groupId, string $serviceName, bool $allowed = true): void
    {
        if (!isset($this->rules['groups'][$groupId])) {
            $this->rules['groups'][$groupId] = ['services' => []];
        }
        
        $this->rules['groups'][$groupId]['services'][$serviceName] = $allowed;
        $this->saveRules();
    }
}
