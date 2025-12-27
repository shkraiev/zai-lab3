<?php

namespace App;

use Security\InputFilter;
use Security\ACL;
use Security\Sensor;
use Auth\AuthController;

class Router
{
    private ACL $acl;
    private Sensor $sensor;
    private array $enabledServices;
    private string $configPath;

    public function __construct(ACL $acl, Sensor $sensor, string $configPath = null)
    {
        $this->acl = $acl;
        $this->sensor = $sensor;
        $this->configPath = $configPath ?? __DIR__ . '/../../config/enabled_services.php';
        $this->enabledServices = $this->loadEnabledServices();
    }

    public function route(): array
    {
        $allowedParams = [
            'service' => 'service_name',
            'action' => 'alphanum',
            'id' => 'int'
        ];
        
        $params = InputFilter::whitelistParams($_GET, $allowedParams);
        
        $serviceName = $params['service'] ?? 'login';
        
        if (!$this->isServiceEnabled($serviceName)) {
            $this->logUnauthorizedAccess(0, $serviceName, 'Service not enabled');
            return [
                'service' => 'error',
                'action' => 'service_disabled',
                'message' => 'Service is not enabled.',
                'params' => []
            ];
        }
        
        $userId = AuthController::getUserId();
        if ($userId > 0) {
            if (!$this->acl->check($userId, $serviceName)) {
                $this->logUnauthorizedAccess($userId, $serviceName, 'ACL denied');
                return [
                    'service' => 'error',
                    'action' => 'unauthorized',
                    'message' => 'You do not have permission to access this service.',
                    'params' => []
                ];
            }
            
            $this->acl->userId = $userId;
            $this->acl->serviceName = $serviceName;
            $this->acl->action = $params['action'] ?? 'index';
        } else {
            if ($serviceName !== 'login' && $serviceName !== 'token-verify') {
                $this->logUnauthorizedAccess(0, $serviceName, 'Not authenticated');
                return [
                    'service' => 'login',
                    'action' => 'index',
                    'message' => 'Please log in to continue.',
                    'params' => []
                ];
            }
        }
        
        return [
            'service' => $serviceName,
            'action' => $params['action'] ?? 'index',
            'params' => $params
        ];
    }

    private function loadEnabledServices(): array
    {
        if (!file_exists($this->configPath)) {
            return [];
        }
        
        return require $this->configPath;
    }

    private function isServiceEnabled(string $serviceName): bool
    {
        $isList = false;
        if (function_exists('array_is_list')) {
            $isList = array_is_list($this->enabledServices);
        } else {
            $keys = array_keys($this->enabledServices);
            $isList = $keys === array_keys($keys);
        }
        
        if ($isList) {
            return in_array($serviceName, $this->enabledServices, true);
        } else {
            return !empty($this->enabledServices[$serviceName]);
        }
    }

    private function logUnauthorizedAccess(int $userId, string $serviceName, string $reason): void
    {
        $this->sensor->logUnauthorized($userId, $serviceName);
        $this->acl->report($userId, $serviceName);
    }

    public function getEnabledServices(): array
    {
        return $this->enabledServices;
    }
}
