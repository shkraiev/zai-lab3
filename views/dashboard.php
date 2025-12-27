<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Dashboard - Lab 3</title>
    <link rel="stylesheet" href="/style.css">
</head>
<body>
    <div class="container">
        <div class="menu">
            <a href="?service=dashboard">Dashboard</a>
            <a href="?service=login">Login</a>
            <?php if (Auth\AuthController::isLoggedIn()): ?>
                <form method="POST" action="" style="display: inline;">
                    <input type="hidden" name="action" value="logout">
                    <button type="submit">Logout</button>
                </form>
            <?php endif; ?>
        </div>
        
        <h1>Dashboard</h1>
        
        <?php if (isset($viewMessage) && $viewMessage): ?>
            <div class="message success">
                <?php echo htmlspecialchars($viewMessage); ?>
            </div>
        <?php endif; ?>
        
        <p>You have successfully logged in using two-step authentication.</p>
        
        <p><strong>User ID:</strong> <?php echo htmlspecialchars(Auth\AuthController::getUserId()); ?></p>
        
        <?php if (isset($acl)): ?>
            <p><strong>ACL Info:</strong> <?php echo htmlspecialchars($acl->whoAmI()); ?></p>
        <?php endif; ?>
        
        <h2>Security Features</h2>
        <ul>
            <li>HTTPS enforcement (configured)</li>
            <li>Two-step login with email token</li>
            <li>Account lockout after failed attempts</li>
            <li>Input filtering and whitelisting</li>
            <li>SQL injection protection (prepared statements)</li>
            <li>Session regeneration after login</li>
            <li>Constant-time token comparison</li>
            <li>ACL-based access control</li>
        </ul>
    </div>
</body>
</html>
