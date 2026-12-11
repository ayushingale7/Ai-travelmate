<?php
session_start();
require_once 'db.php';

header('Content-Type: application/json');

$action = $_GET['action'] ?? $_POST['action'] ?? '';

if ($action === 'register') {
    $fullname = trim($_POST['fullname'] ?? '');
    $email = filter_var(trim($_POST['email'] ?? ''), FILTER_VALIDATE_EMAIL);
    $password = $_POST['password'] ?? '';

    if (!$fullname || !$email || strlen($password) < 6) {
        echo json_encode(['success' => false, 'message' => 'Please provide valid inputs (Password minimum 6 characters).']);
        exit();
    }

    // Check if email already exists
    $stmt = $pdo->prepare('SELECT id FROM users WHERE email = ?');
    $stmt->execute([$email]);
    if ($stmt->fetch()) {
        echo json_encode(['success' => false, 'message' => 'Email address is already registered.']);
        exit();
    }

    // Hash password and save user
    $hashedPassword = password_hash($password, PASSWORD_BCRYPT);
    $insert = $pdo->prepare('INSERT INTO users (fullname, email, password) VALUES (?, ?, ?)');
    
    if ($insert->execute([$fullname, $email, $hashedPassword])) {
        $_SESSION['user_id'] = $pdo->lastInsertId();
        $_SESSION['user_name'] = $fullname;
        $_SESSION['user_email'] = $email;

        echo json_encode(['success' => true, 'message' => 'Registration successful!', 'user' => ['name' => $fullname, 'email' => $email]]);
    } else {
        echo json_encode(['success' => false, 'message' => 'Registration failed. Please try again.']);
    }
    exit();
}

if ($action === 'login') {
    $email = filter_var(trim($_POST['email'] ?? ''), FILTER_VALIDATE_EMAIL);
    $password = $_POST['password'] ?? '';

    if (!$email || !$password) {
        echo json_encode(['success' => false, 'message' => 'Please fill in all fields.']);
        exit();
    }

    $stmt = $pdo->prepare('SELECT * FROM users WHERE email = ?');
    $stmt->execute([$email]);
    $user = $stmt->fetch();

    if ($user && password_verify($password, $user['password'])) {
        $_SESSION['user_id'] = $user['id'];
        $_SESSION['user_name'] = $user['fullname'];
        $_SESSION['user_email'] = $user['email'];

        echo json_encode(['success' => true, 'message' => 'Login successful!', 'user' => ['name' => $user['fullname'], 'email' => $user['email']]]);
    } else {
        echo json_encode(['success' => false, 'message' => 'Invalid email or password.']);
    }
    exit();
}

if ($action === 'logout') {
    session_unset();
    session_destroy();
    echo json_encode(['success' => true, 'message' => 'Logged out successfully.']);
    exit();
}

if ($action === 'check') {
    if (isset($_SESSION['user_id'])) {
        echo json_encode(['loggedIn' => true, 'user' => ['name' => $_SESSION['user_name'], 'email' => $_SESSION['user_email']]]);
    } else {
        echo json_encode(['loggedIn' => false]);
    }
    exit();
}

echo json_encode(['success' => false, 'message' => 'Invalid action request.']);
?>