<?php

session_start();

error_reporting(E_ALL);
ini_set('display_errors', '1');

spl_autoload_register(function ($class) {
    $baseDir = __DIR__ . '/../src/';
    $file = $baseDir . str_replace('\\', '/', $class) . '.php';
    
    if (file_exists($file)) {
        require $file;
    }
});

require_once __DIR__ . '/../database/init.php';

use App\Router;
use Security\ACL;
use Security\Sensor;
use Security\RateLimiter;
use Auth\AuthController;

try {
    $db = getDbConnection();
    
    $rateLimiter = new RateLimiter(
        __DIR__ . '/../storage/rate_limits.json',
        maxAttempts: 5,
        lockoutMinutes: 15
    );
    
    $acl = new ACL(__DIR__ . '/../storage/acl.json', $db);
    $sensor = new Sensor(__DIR__ . '/../storage/unauthorized_access.log');
    $router = new Router($acl, $sensor, __DIR__ . '/../config/enabled_services.php');
    
    $authController = new AuthController($db, $rateLimiter, tokenExpiryMinutes: 15);
    
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        if (isset($_POST['action'])) {
            switch ($_POST['action']) {
                case 'login':
                    $result = $authController->handleLogin($_POST);
                    $_SESSION['auth_message'] = $result['message'];
                    if ($result['success']) {
                        if (isset($result['token'])) {
                            $_SESSION['auth_token'] = $result['token'];
                        }
                        header('Location: ?service=token-verify');
                        exit;
                    }
                    break;
                    
                case 'token-verify':
                    $result = $authController->handleTokenVerify($_POST);
                    $_SESSION['auth_message'] = $result['message'];
                    if ($result['success'] && isset($result['redirect'])) {
                        header('Location: ' . $result['redirect']);
                        exit;
                    }
                    break;
                    
                case 'logout':
                    AuthController::logout();
                    header('Location: ?service=login');
                    exit;
            }
        }
    }
    
    $route = $router->route();
    
    $message = $_SESSION['auth_message'] ?? null;
    if (isset($_SESSION['auth_message'])) {
        unset($_SESSION['auth_message']);
    }
    
    $service = $route['service'];
    $action = $route['action'];
    
    $viewMessage = $message ?? ($route['message'] ?? null);
    
    $viewPath = __DIR__ . '/../views/' . $service . '.php';
    
    if (file_exists($viewPath)) {
        require $viewPath;
    } else {
        require __DIR__ . '/../views/login.php';
    }
    
} catch (Exception $e) {
    error_log("Application error: " . $e->getMessage());
    http_response_code(500);
    echo "<!DOCTYPE html><html><head><title>Error</title></head><body>";
    echo "<h1>Application Error</h1>";
    echo "<p>An error occurred. Please try again later.</p>";
    if (ini_get('display_errors')) {
        echo "<pre>" . htmlspecialchars($e->getMessage()) . "</pre>";
    }
    echo "</body></html>";
}
