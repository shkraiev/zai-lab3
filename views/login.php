<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Login - Lab 3</title>
    <link rel="stylesheet" href="/style.css">
</head>
<body>
    <div class="container">
        <h1>Login</h1>
        <p>Two-step authentication required</p>
        
        <?php if (isset($viewMessage) && $viewMessage): ?>
            <div class="message <?php echo strpos($viewMessage, 'successful') !== false ? 'success' : 'error'; ?>">
                <?php echo htmlspecialchars($viewMessage); ?>
            </div>
        <?php endif; ?>
        
        <form method="POST" action="">
            <input type="hidden" name="action" value="login">
            
            <label for="email">Email or Username:</label>
            <input type="text" id="email" name="email" required autocomplete="username">
            <p style="font-size: 12px; color: #666; margin-top: -8px;">Enter your email or username</p>
            
            <label for="password">Password:</label>
            <input type="password" id="password" name="password" required autocomplete="current-password">
            <p style="font-size: 12px; color: #666; margin-top: -8px;">Enter your password</p>
            
            <button type="submit">Send Token</button>
        </form>
        
        <div class="info">
            <strong>Test Accounts:</strong><br>
            admin@example.com / password123<br>
            user1@example.com / password123<br><br>
            <strong>Note:</strong> This form is designed to test SQL injection resistance. 
            All inputs are filtered and queries use prepared statements.
        </div>
    </div>
</body>
</html>
