# Repository Guidelines

## Project Structure

This directory is empty apart from this guide. When adding the first module, document the source, test, and asset locations in a root `README.md`. Follow the chosen framework's default layout when it provides one. Keep generated build output and local configuration out of source control by adding the appropriate entries to `.gitignore`.

## Build, Test, and Development Commands

With the first runnable change, document the required runtime and tool versions, dependency installation, and the commands for running locally, building, and testing. Verify the documented commands from a clean checkout. If a formatter or linter is configured, include its check command and run it before submitting changes.

## Coding Style and Naming

Follow the formatting and naming conventions of the language and surrounding files. If the initial setup adds a formatter, commit its configuration so contributors can reproduce the same output. Use descriptive file and symbol names that reflect what the code does, and keep unrelated formatting changes in a separate commit.

## Testing

Use the project's test runner once one is configured. Add regression tests for bug fixes and cover the expected behavior and relevant edge cases for new features. Follow the runner's test discovery conventions and document the command for running the suite.

## Commits and Pull Requests

Use concise, imperative commit subjects, such as `Add local development setup`. In pull requests, explain what changed and why, list the checks you ran and their results, and link the related issue if one exists. Include screenshots for visible interface changes when they help reviewers verify the result.
