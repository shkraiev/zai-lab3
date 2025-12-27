<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Error - Lab 3</title>
    <link rel="stylesheet" href="/style.css">
</head>
<body>
    <div class="container">
        <h1>Access Denied</h1>
        
        <div class="message error">
            <?php echo isset($viewMessage) ? htmlspecialchars($viewMessage) : 'You do not have permission to access this resource.'; ?>
        </div>
        
        <p>
            <a href="?service=login">Return to Login</a> | 
            <a href="?service=dashboard">Go to Dashboard</a>
        </p>
    </div>
</body>
</html>
