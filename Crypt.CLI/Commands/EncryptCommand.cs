using Crypt.CLI.Passwords;
using Microsoft.Extensions.Logging;

namespace Crypt.CLI.Commands
{
    /// <summary>
    /// <c>dotnet-crypt encrypt -i &lt;file|folder&gt; [-o &lt;path&gt;] [-p &lt;password&gt;] [--overwrite]</c>
    /// </summary>
    public sealed class EncryptCommand : CryptCommand
    {
        /// <summary>
        /// The name of the command.
        /// </summary>
        public const string CommandName = "encrypt";

        /// <summary>
        /// Initializes a new instance of the <see cref="EncryptCommand"/> class.
        /// </summary>
        public EncryptCommand(ILogger<EncryptCommand> logger, PasswordResolver passwordResolver)
            : base(CommandName, "Encrypts a file or folder with a password.", logger)
        {
            this.Options.Add(ProgramOptions.CipherOption);

            this.SetAction((parseResult, cancellationToken) => this.ExecuteAsync(async () =>
            {
                var inputPath = parseResult.GetRequiredValue(ProgramOptions.InputOption);
                var outputPath = parseResult.GetValue(ProgramOptions.OutputOption);
                var options = new EncryptionOptions
                {
                    Cipher = parseResult.GetValue(ProgramOptions.CipherOption) ?? EncryptionOptions.Default.Cipher,
                    Overwrite = parseResult.GetValue(ProgramOptions.OverwriteOption),
                };
                var password = passwordResolver.Resolve(
                    parseResult.GetValue(ProgramOptions.PasswordOption),
                    Environment.GetEnvironmentVariable(PasswordResolver.EnvironmentVariableName),
                    confirm: true);

                var encryptedPath = await CryptoHelper.EncryptFileAsync(inputPath, outputPath, password, options, cancellationToken);

                logger.LogInformation("Encrypted '{InputPath}' to '{OutputPath}' using {Cipher}", inputPath, encryptedPath, CipherNames.GetName(options.Cipher));
            }));
        }
    }
}
