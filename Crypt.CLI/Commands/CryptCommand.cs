using System.CommandLine;
using Crypt.CLI.Passwords;
using Microsoft.Extensions.Logging;

namespace Crypt.CLI.Commands
{
    /// <summary>
    /// Base class of the encrypt and decrypt commands: shared options and mapping of errors to exit codes.
    /// </summary>
    public abstract class CryptCommand : Command
    {
        private readonly ILogger logger;

        /// <summary>
        /// Initializes a new instance of the <see cref="CryptCommand"/> class.
        /// </summary>
        protected CryptCommand(string name, string description, ILogger logger)
            : base(name, description)
        {
            this.logger = logger;

            this.Options.Add(ProgramOptions.InputOption);
            this.Options.Add(ProgramOptions.OutputOption);
            this.Options.Add(ProgramOptions.PasswordOption);
            this.Options.Add(ProgramOptions.OverwriteOption);
        }

        /// <summary>
        /// Runs <paramref name="action"/> and turns expected errors into a log message and an exit code.
        /// </summary>
        protected async Task<int> ExecuteAsync(Func<Task> action)
        {
            try
            {
                await action().ConfigureAwait(false);
                return ExitCodes.Success;
            }
            catch (InvalidPasswordException ex)
            {
                this.logger.LogError("{Message}", ex.Message);
                return ExitCodes.InvalidPassword;
            }
            catch (Exception ex) when (ex is EncryptionException or PasswordException or IOException or UnauthorizedAccessException or ArgumentException)
            {
                this.logger.LogError("{Message}", ex.Message);
                return ExitCodes.Error;
            }
        }
    }
}
