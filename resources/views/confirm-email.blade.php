<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Confirm Your Email Address</title>
</head>
<body>
    <main style="max-width:480px;margin:4rem auto;font-family:system-ui,sans-serif;padding:1.5rem;border:1px solid #e5e7eb;border-radius:8px;">
        <h1>Confirm your email address</h1>
        <p>Click the button below to confirm you own this email address. Automated link scanners will not activate your account.</p>
        <form method="POST" action="{{ $actionUrl }}">
            @csrf
            <button type="submit" style="padding:0.75rem 1.25rem;background:#111827;color:#fff;border:none;border-radius:6px;cursor:pointer;">
                Confirm Email Address
            </button>
        </form>
    </main>
</body>
</html>
