# Password Coach

A command-line tool that rates a password the way an attacker would try to guess it, and says how to make it stronger. It never shows, saves or sends a password.

**Built for:** Workora Cyber Security, Task 1 (Password Strength Checker)

## Screenshots

### Automated Checks
![Check Results](screenshots/01-check-results.png)

### Practice Password Report
![Practice Report](screenshots/02-practice-results.png)

### Password Test Results
![Password Results](screenshots/03-password-results.png)


## What it does

- Checks a password policy: length, the four kinds of character, and no user name inside
- Shows the simple character-set estimate next to a realistic one
- Finds common words (even with @ for a), sequences, repeats, keyboard rows, years and breached passwords
- Works out the cheapest way to guess the whole password, in bits and in time
- Rates it Weak, Moderate, Strong or Exceptional, with advice that never repeats the password
- Rates a whole practice file at once and saves the results without passwords

## Run it

1. Install Python 3.10 or newer.
2. Rate a password: `python coach.py` (nothing shows as you type).
3. Rate the practice passwords: `python coach.py --file data/practice-passwords.csv`.
4. Run the checks: `python check.py`.

## How I checked it


- Ran all 15 automated checks using `python check.py`; all passed.
- Tested weak, moderate and strong password examples manually.
- Tested all 21 made-up practice passwords using the practice CSV file.
- Verified that the generated report does not contain passwords.

## Use it responsibly

- Test only your own passwords and the provided practice files.
- Never enter or test someone else's password without permission.
- This tool is for educational purposes only.
- The tool does not display, save or send passwords.
- The practice passwords are made up for testing.
## What this project taught me

This project helped me understand how password security works from an attacker's perspective. I learned about password entropy, character sets, common password patterns, breached password checks and guessing time calculations.

The most challenging part was calculating the cheapest guessing method by combining different password patterns. I also learned why a long passphrase can be stronger than a short password with many symbols.

In the future, I would like to improve this tool with more realistic password pattern detection and secure breach-checking methods.
