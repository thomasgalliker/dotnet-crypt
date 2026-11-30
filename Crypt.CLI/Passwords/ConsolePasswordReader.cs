using System.Text;

namespace Crypt.CLI.Passwords
{
    /// <summary>
    /// Reads a password from the console: hidden key by key in a terminal,
    /// or as a plain line when input is redirected (pipe, IDE run console).
    /// </summary>
    public sealed class ConsolePasswordReader : IPasswordReader
    {
        /// <inheritdoc />
        public bool IsInteractive => !Console.IsInputRedirected;

        /// <inheritdoc />
        public string? ReadPassword(string prompt)
        {
            Console.Error.Write(prompt);

            if (!this.IsInteractive)
            {
                var line = Console.In.ReadLine();
                Console.Error.WriteLine();
                return line;
            }

            var password = new StringBuilder();
            while (true)
            {
                var keyInfo = Console.ReadKey(intercept: true);
                if (keyInfo.Key == ConsoleKey.Enter)
                {
                    break;
                }

                if (keyInfo.Key == ConsoleKey.Backspace)
                {
                    if (password.Length > 0)
                    {
                        password.Length--;
                    }
                }
                else if (!char.IsControl(keyInfo.KeyChar))
                {
                    password.Append(keyInfo.KeyChar);
                }
            }

            Console.Error.WriteLine();
            return password.ToString();
        }
    }
}
