using System.CommandLine;
using System.CommandLine.Parsing;
using Crypt.Passwords;
using Microsoft.Extensions.Logging;

namespace Crypt.Commands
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

            this.Arguments.Add(ProgramOptions.InputArgument);
            this.Options.Add(ProgramOptions.InputOption);
            this.Options.Add(ProgramOptions.OutputOption);
            this.Options.Add(ProgramOptions.PasswordOption);
            this.Options.Add(ProgramOptions.OverwriteOption);

            this.Validators.Add(ValidateInput);
        }

        /// <summary>
        /// Gets the input path, given either as the first argument or with <c>--in</c>.
        /// </summary>
        protected static string GetInputPath(ParseResult parseResult)
        {
            return parseResult.GetValue(ProgramOptions.InputOption)
                   ?? parseResult.GetValue(ProgramOptions.InputArgument)
                   ?? throw new InvalidOperationException("The input path is missing; it should have been rejected by the parser.");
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

        private static void ValidateInput(CommandResult commandResult)
        {
            var hasArgument = commandResult.GetValue(ProgramOptions.InputArgument) is not null;
            var hasOption = commandResult.GetValue(ProgramOptions.InputOption) is not null;

            if (hasArgument && hasOption)
            {
                commandResult.AddError("Specify the input either as argument or with --in, not both.");
            }
            else if (!hasArgument && !hasOption)
            {
                commandResult.AddError("The input file or folder is required: pass it as argument or with --in.");
            }
        }
    }
}
