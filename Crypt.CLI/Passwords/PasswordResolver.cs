using Microsoft.Extensions.Logging;

namespace Crypt.CLI.Passwords
{
    /// <summary>
    /// Picks the password from the command line option, the environment variable or the interactive prompt (in this order).
    /// </summary>
    public sealed class PasswordResolver
    {
        /// <summary>
        /// The environment variable that can hold the password.
        /// </summary>
        public const string EnvironmentVariableName = "DOTNET_CRYPT_PASSWORD";

        private readonly ILogger<PasswordResolver> logger;
        private readonly IPasswordReader passwordReader;

        /// <summary>
        /// Initializes a new instance of the <see cref="PasswordResolver"/> class.
        /// </summary>
        public PasswordResolver(ILogger<PasswordResolver> logger, IPasswordReader passwordReader)
        {
            this.logger = logger;
            this.passwordReader = passwordReader;
        }

        /// <summary>
        /// Returns the password to use.
        /// </summary>
        /// <param name="optionValue">The value of the <c>--password</c> option, if given.</param>
        /// <param name="environmentValue">The value of <see cref="EnvironmentVariableName"/>, if set.</param>
        /// <param name="confirm"><c>true</c> to ask twice when the password is typed hidden in a terminal (used for encryption).</param>
        /// <exception cref="PasswordException">No password is available, it is empty, or the confirmation does not match.</exception>
        public string Resolve(string? optionValue, string? environmentValue, bool confirm)
        {
            if (!string.IsNullOrEmpty(optionValue))
            {
                this.logger.LogWarning(
                    "A password given with --password can end up in the shell history. " +
                    "Prefer the environment variable {EnvironmentVariableName} or the interactive prompt.",
                    EnvironmentVariableName);
                return optionValue;
            }

            if (!string.IsNullOrEmpty(environmentValue))
            {
                return environmentValue;
            }

            var password = this.passwordReader.ReadPassword("Password: ")
                ?? throw new PasswordException($"No password given. Use --password, set {EnvironmentVariableName} or type it when asked.");

            if (password.Length == 0)
            {
                throw new PasswordException("The password must not be empty.");
            }

            // Only a hidden password typed on the keyboard is confirmed; redirected input (pipe, IDE console)
            // usually holds the password once and shows what is typed anyway.
            if (confirm && this.passwordReader.IsInteractive &&
                !string.Equals(password, this.passwordReader.ReadPassword("Confirm password: "), StringComparison.Ordinal))
            {
                throw new PasswordException("The passwords do not match.");
            }

            return password;
        }
    }
}
