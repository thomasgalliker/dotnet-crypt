using Crypt.CLI.Passwords;
using Microsoft.Extensions.Logging;

namespace Crypt.CLI.Commands
{
    /// <summary>
    /// <c>dotnet-crypt decrypt -i &lt;file.encrypted&gt; [-o &lt;path&gt;] [-p &lt;password&gt;] [--overwrite]</c>
    /// </summary>
    public sealed class DecryptCommand : CryptCommand
    {
        /// <summary>
        /// The name of the command.
        /// </summary>
        public const string CommandName = "decrypt";

        /// <summary>
        /// Initializes a new instance of the <see cref="DecryptCommand"/> class.
        /// </summary>
        public DecryptCommand(ILogger<DecryptCommand> logger, PasswordResolver passwordResolver)
            : base(CommandName, "Decrypts a file or folder that was encrypted with dotnet-crypt.", logger)
        {
            this.SetAction((parseResult, cancellationToken) => this.ExecuteAsync(async () =>
            {
                var inputPath = parseResult.GetRequiredValue(ProgramOptions.InputOption);
                var outputPath = parseResult.GetValue(ProgramOptions.OutputOption);
                var options = new EncryptionOptions { Overwrite = parseResult.GetValue(ProgramOptions.OverwriteOption) };
                var password = passwordResolver.Resolve(
                    parseResult.GetValue(ProgramOptions.PasswordOption),
                    Environment.GetEnvironmentVariable(PasswordResolver.EnvironmentVariableName),
                    confirm: false);

                var decryptedPath = await CryptoHelper.DecryptFileAsync(inputPath, outputPath, password, options, cancellationToken);

                logger.LogInformation("Decrypted '{InputPath}' to '{OutputPath}'", inputPath, decryptedPath);
            }));
        }
    }
}
