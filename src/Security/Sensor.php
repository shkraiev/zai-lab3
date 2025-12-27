<?php

namespace Security;

class Sensor
{
    private string $logPath;
    private bool $whichBrowserAvailable;

    public function __construct(string $logPath)
    {
        $this->logPath = $logPath;
        
        $this->whichBrowserAvailable = class_exists('WhichBrowser\Parser');
        
        $dir = dirname($logPath);
        if (!is_dir($dir)) {
            mkdir($dir, 0755, true);
        }
    }

    public function logUnauthorized(int $userID, string $serviceName, ?string $ipAddress = null, ?string $userAgent = null): void
    {
        $ipAddress = $ipAddress ?? $this->getClientIp();
        $userAgent = $userAgent ?? ($_SERVER['HTTP_USER_AGENT'] ?? 'Unknown');
        
        $browserInfo = $this->parseUserAgent($userAgent);
        
        $logEntry = [
            'timestamp' => date('Y-m-d H:i:s'),
            'user_id' => $userID,
            'service' => $serviceName,
            'ip_address' => $ipAddress,
            'user_agent' => $userAgent,
            'browser_info' => $browserInfo
        ];
        
        $logLine = json_encode($logEntry) . "\n";
        file_put_contents($this->logPath, $logLine, FILE_APPEND | LOCK_EX);
    }

    private function parseUserAgent(string $userAgent): array
    {
        if ($this->whichBrowserAvailable) {
            try {
                $parser = new \WhichBrowser\Parser($userAgent);
                
                return [
                    'browser_name' => $parser->browser->name ?? 'Unknown',
                    'browser_version' => $parser->browser->version->value ?? 'Unknown',
                    'os_name' => $parser->os->name ?? 'Unknown',
                    'os_version' => $parser->os->version->value ?? 'Unknown',
                    'device_type' => $parser->device->type ?? 'Unknown',
                    'device_manufacturer' => $parser->device->manufacturer ?? 'Unknown',
                    'device_model' => $parser->device->model ?? 'Unknown'
                ];
            } catch (\Exception $e) {
                return $this->getBasicBrowserInfo($userAgent);
            }
        }
        
        return $this->getBasicBrowserInfo($userAgent);
    }

    private function getBasicBrowserInfo(string $userAgent): array
    {
        $info = [
            'browser_name' => 'Unknown',
            'browser_version' => 'Unknown',
            'os_name' => 'Unknown',
            'os_version' => 'Unknown',
            'device_type' => 'Unknown',
            'device_manufacturer' => 'Unknown',
            'device_model' => 'Unknown',
            'raw_user_agent' => $userAgent
        ];
        
        if (preg_match('/(Chrome|Firefox|Safari|Edge|Opera|MSIE|Trident)/i', $userAgent, $matches)) {
            $info['browser_name'] = $matches[1];
        }
        
        if (preg_match('/(Windows|Linux|Mac|Android|iOS)/i', $userAgent, $matches)) {
            $info['os_name'] = $matches[1];
        }
        
        return $info;
    }

    private function getClientIp(): string
    {
        $ipKeys = ['HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP', 'REMOTE_ADDR'];
        
        foreach ($ipKeys as $key) {
            if (!empty($_SERVER[$key])) {
                $ip = $_SERVER[$key];
                if (strpos($ip, ',') !== false) {
                    $ip = trim(explode(',', $ip)[0]);
                }
                if (filter_var($ip, FILTER_VALIDATE_IP)) {
                    return $ip;
                }
            }
        }
        
        return '0.0.0.0';
    }

    public function getRecentLogs(int $limit = 100): array
    {
        if (!file_exists($this->logPath)) {
            return [];
        }
        
        $lines = file($this->logPath, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        $logs = [];
        
        $lines = array_reverse($lines);
        
        foreach (array_slice($lines, 0, $limit) as $line) {
            $log = json_decode($line, true);
            if ($log) {
                $logs[] = $log;
            }
        }
        
        return $logs;
    }
}
