# ConsultBook — Local Installation Guide

## Requirements
- Windows computer
- XAMPP with Apache, PHP, and MySQL
- Web browser
- ConsultBook project files
- Database schema and authorized test data

## Installation

1. Install XAMPP.
2. Start Apache and MySQL from the XAMPP Control Panel.
3. Place the ConsultBook project in:
   C:\xampp\htdocs\consultation_system
4. Open phpMyAdmin and create the database required by the project configuration.
5. Import the ConsultBook SQL dump.
6. Configure the local database connection using the project's configuration settings.
7. Open the application at:
   http://localhost/consultation_system/login.php

## Email Verification

ConsultBook uses email OTP verification for registration,
login, and password recovery.

Configure SMTP credentials securely in the local
configuration before testing email-related features.

## Security Reminders

- Never publish database passwords or SMTP credentials.
- Do not commit real secret configuration files.
- Use authorized test accounts during demonstrations.
- Keep local development credentials private.
- Verify login, registration, OTP, and booking workflows.

## Troubleshooting

If the application cannot connect to the database:
- Confirm MySQL is running.
- Verify database credentials and database name.
- Confirm the required tables have been imported.

If the application does not load:
- Confirm Apache is running.
- Check that the project is inside htdocs.
- Verify the local application URL.

If OTP emails are not received:
- Verify the SMTP settings.
- Check network connectivity.
- Inspect application error logs without exposing secrets.
