using System.CommandLine;
using System.Reflection;
using Crypt.CLI.Commands;
using Crypt.CLI.Logging;
using Crypt.CLI.Passwords;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Console;

namespace Crypt.CLI
{
    internal class Program
    {
        private static async Task<int> Main(string[] args)
        {
            Console.WriteLine(
                $"dotnet-crypt version {GetAssemblyVersion()}{Environment.NewLine}" +
                $"Copyright(C) superdev GmbH. All rights reserved.{Environment.NewLine}");

            await using var serviceProvider = BuildServiceProvider();
            var rootCommand = BuildRootCommand(serviceProvider);

            return await rootCommand.Parse(args).InvokeAsync().ConfigureAwait(false);
        }

        private static string? GetAssemblyVersion()
        {
            var assembly = typeof(Program).Assembly;
            return assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
                   ?? assembly.GetName().Version?.ToString();
        }

        private static RootCommand BuildRootCommand(IServiceProvider serviceProvider)
        {
            var rootCommand = new RootCommand("Encrypt and decrypt files and folders with a password.");

            var commands = serviceProvider.GetServices<Command>();
            foreach (var command in commands)
            {
                rootCommand.Add(command);
            }

            return rootCommand;
        }

        private static ServiceProvider BuildServiceProvider()
        {
            var services = new ServiceCollection();

            services.AddLogging(o =>
            {
                o.ClearProviders();
                o.SetMinimumLevel(LogLevel.Information);
                o.AddConsole(c =>
                {
                    c.FormatterName = PlainConsoleFormatter.FormatterName;
                    c.LogToStandardErrorThreshold = LogLevel.Warning;
                });
                o.AddConsoleFormatter<PlainConsoleFormatter, ConsoleFormatterOptions>();
            });

            services.AddSingleton<IPasswordReader, ConsolePasswordReader>();
            services.AddSingleton<PasswordResolver>();

            services.AddSingleton<Command, EncryptCommand>();
            services.AddSingleton<Command, DecryptCommand>();

            return services.BuildServiceProvider();
        }
    }
}
