<?php

namespace Security;

class InputFilter
{
    public static function filter($value, string $type = 'string', int $maxLength = 255)
    {
        if ($value === null || $value === '') {
            return null;
        }

        switch ($type) {
            case 'string':
                if (!is_string($value)) {
                    return null;
                }
                if (!mb_check_encoding($value, 'UTF-8')) {
                    return null;
                }
                $filtered = trim($value);
                $filtered = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $filtered);
                if (strlen($filtered) > $maxLength || strlen($filtered) === 0) {
                    return null;
                }
                return $filtered;

            case 'int':
                $filtered = filter_var($value, FILTER_VALIDATE_INT);
                return $filtered !== false ? $filtered : null;

            case 'email':
                $filtered = filter_var($value, FILTER_SANITIZE_EMAIL);
                $filtered = filter_var($filtered, FILTER_VALIDATE_EMAIL);
                if ($filtered && strlen($filtered) > $maxLength) {
                    return null;
                }
                return $filtered;

            case 'alphanum':
                $filtered = preg_replace('/[^a-zA-Z0-9]/', '', $value);
                if (strlen($filtered) > $maxLength) {
                    return null;
                }
                return $filtered;

            case 'service_name':
                $filtered = preg_replace('/[^a-zA-Z0-9_-]/', '', $value);
                if (strlen($filtered) > $maxLength) {
                    return null;
                }
                return $filtered;

            default:
                return null;
        }
    }

    public static function filterArray(array $data, array $rules): array
    {
        $filtered = [];
        
        foreach ($rules as $field => $rule) {
            $type = $rule['type'] ?? 'string';
            $maxLength = $rule['maxLength'] ?? 255;
            
            if (isset($data[$field])) {
                $filtered[$field] = self::filter($data[$field], $type, $maxLength);
            } else {
                $filtered[$field] = null;
            }
        }
        
        return $filtered;
    }

    public static function whitelistParams(array $params, array $allowed): array
    {
        $filtered = [];
        
        foreach ($allowed as $param => $type) {
            if (isset($params[$param])) {
                $filtered[$param] = self::filter($params[$param], $type);
            }
        }
        
        return $filtered;
    }
}
