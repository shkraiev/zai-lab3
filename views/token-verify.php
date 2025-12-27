<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Verify Token - Lab 3</title>
    <link rel="stylesheet" href="/style.css">
</head>
<body>
    <div class="container">
        <h1>Verify Token</h1>
        <p>Enter the token sent to your email</p>
        
        <?php if (isset($viewMessage) && $viewMessage): ?>
            <div class="message <?php 
                echo strpos($viewMessage, 'successful') !== false ? 'success' : 
                    (strpos($viewMessage, 'sent') !== false ? 'info' : 'error'); 
            ?>">
                <?php echo htmlspecialchars($viewMessage); ?>
            </div>
        <?php endif; ?>
        
        <?php if (isset($_SESSION['auth_token'])): ?>
            <div class="message info">
                <strong>DEV: token (copy this)</strong>
                <pre><?php echo htmlspecialchars($_SESSION['auth_token']); ?></pre>
            </div>
        <?php endif; ?>
        
        <form method="POST" action="">
            <input type="hidden" name="action" value="token-verify">
            
            <label for="token">Token:</label>
            <input type="text" id="token" name="token" required autocomplete="off" 
                   placeholder="Enter 32-character token" maxlength="32">
            <p style="font-size: 12px; color: #666; margin-top: -8px;">Enter the token from your email</p>
            
            <button type="submit">Verify & Login</button>
        </form>
        
        <div class="info">
            <strong>Note:</strong> Token expires in 15 minutes.
        </div>
    </div>
</body>
</html>
