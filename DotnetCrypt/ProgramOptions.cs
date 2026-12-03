using System.CommandLine;
using Crypt.Passwords;

namespace Crypt
{
    /// <summary>
    /// The <see cref="Option{T}"/> instances shared by the commands.
    /// </summary>
    public static class ProgramOptions
    {
        /// <summary>
        /// The file or folder to read, given as the first argument instead of <see cref="InputOption"/>.
        /// </summary>
        public static readonly Argument<string?> InputArgument = new Argument<string?>("input")
        {
            Description = "The input file or folder. Same as --in.",
            Arity = ArgumentArity.ZeroOrOne,
        };

        /// <summary>
        /// The file or folder to read. Either this or <see cref="InputArgument"/> is required.
        /// </summary>
        public static readonly Option<string?> InputOption = new Option<string?>(
            name: "--in",
            aliases: new[] { "-i" })
        {
            Description = "The input file or folder.",
            Required = false,
        };

        /// <summary>
        /// The file or folder to write.
        /// </summary>
        public static readonly Option<string?> OutputOption = new Option<string?>(
            name: "--out",
            aliases: new[] { "-o" })
        {
            Description = $"The output path. If omitted, '{CryptoHelper.FileExtension}' is added to or removed from the input path.",
            Required = false,
        };

        /// <summary>
        /// The password, if it is not taken from the environment or the interactive prompt.
        /// </summary>
        public static readonly Option<string?> PasswordOption = new Option<string?>(
            name: "--password",
            aliases: new[] { "-p" })
        {
            Description = $"The password. Prefer the environment variable {PasswordResolver.EnvironmentVariableName} or the interactive prompt, " +
                          "since command line arguments end up in the shell history.",
            Required = false,
        };

        /// <summary>
        /// The cipher used for encryption. Decryption reads it from the file.
        /// </summary>
        public static readonly Option<CipherAlgorithm?> CipherOption = CreateCipherOption();

        /// <summary>
        /// Replace an existing output file or folder.
        /// </summary>
        public static readonly Option<bool> OverwriteOption = new Option<bool>(
            name: "--overwrite",
            aliases: new[] { "-f" })
        {
            Description = "Replaces the output file or folder if it already exists.",
            DefaultValueFactory = _ => false,
            Required = false,
            Arity = ArgumentArity.ZeroOrOne,
        };

        private static Option<CipherAlgorithm?> CreateCipherOption()
        {
            // No DefaultValueFactory: help would print the enum name; the default comes from EncryptionOptions instead.
            var option = new Option<CipherAlgorithm?>(name: "--cipher")
            {
                Description = $"The encryption algorithm. Default: {CipherNames.GetName(EncryptionOptions.Default.Cipher)}.",
                CustomParser = result => CipherNames.Parse(result.Tokens[0].Value),
                Required = false,
            };

            option.AcceptOnlyFromAmong(CipherNames.Names.ToArray());
            return option;
        }
    }
}
