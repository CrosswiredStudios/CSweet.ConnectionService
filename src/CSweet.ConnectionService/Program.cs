using CSweet.ConnectionService;
using CSweet.ConnectionService.Core;
using CSweet.ConnectionService.MobileRelay;
using CSweet.ConnectionService.OAuth.Google;

if (args.Contains("--local-setup", StringComparer.Ordinal))
{
    // Do not start HTTP or accept migration/owner-admin switches in a setup invocation.
    // All startup, parser and provider failures use one fixed secret-safe diagnostic.
    try
    {
        var flags = new Dictionary<string, string>(StringComparer.Ordinal);
        for (var i = 0; i < args.Length; i += 2)
        {
            if (i + 1 >= args.Length || args[i] is not ("--local-setup" or "--contentRoot") || !flags.TryAdd(args[i], args[i + 1]))
                throw new ArgumentException();
        }
        var setupBuilder = WebApplication.CreateBuilder(args);
        setupBuilder.Logging.ClearProviders();
        setupBuilder.AddManagedOAuth(); setupBuilder.Services.AddGoogleOAuthSupport();
        await using var setupApp = setupBuilder.Build();
        if (!setupApp.Environment.IsProduction()) throw new InvalidOperationException();
        await setupApp.InitializeManagedOAuth([]);
        var bytes = await LocalSetupFiles.Read(flags["--local-setup"], 65536, default);
        var command = LocalSetupCommand.Parse(bytes);
        await using var scope = setupApp.Services.CreateAsyncScope();
        var result = await scope.ServiceProvider.GetRequiredService<LocalProviderSetup>().Execute(command, default);
        Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(result));
    }
    catch { Console.Error.WriteLine("Local provider setup failed. Check protected files, reviewed identity and current revisions. Do not retry without checking committed state."); Environment.ExitCode = 1; }
    return;
}

var builder = WebApplication.CreateBuilder(args);
if (builder.Configuration.GetValue<bool>("MobileRelay:RelayOnly"))
{
    // Dedicated relay deployment: no managed OAuth store, keys or provider adapters in this process.
    builder.AddMobileRelay();
    var relay = builder.Build();
    if (relay.Services.GetService<MobileRelayRouter>() is null) throw new InvalidOperationException("MobileRelay:RelayOnly requires MobileRelay:Enabled.");
    relay.UseRelayOnlyHosting();
    relay.MapConnectionModules();
    relay.Run();
    return;
}
builder.AddManagedOAuth();
builder.Services.AddGoogleOAuthSupport();
builder.AddMobileRelay(); // off unless MobileRelay:Enabled
var app = builder.Build();
await app.InitializeManagedOAuth(args);
if (args.Contains("--initialize-store", StringComparer.Ordinal) || args.Contains("--migrate-store", StringComparer.Ordinal)) return;
if (args.Contains("--owner-admin", StringComparer.Ordinal))
{
    var index = Array.IndexOf(args, "--owner-admin");
    if (index + 1 >= args.Length) throw new InvalidOperationException("A protected local command file is required.");
    try
    {
        var file = new FileInfo(args[index + 1]); if (file.Length > 65536) throw new InvalidOperationException();
        await using var input = file.OpenRead();
        using var buffer = new MemoryStream(); var chunk = new byte[4096]; int count;
        while ((count = await input.ReadAsync(chunk)) > 0) { if (buffer.Length + count > 65536) throw new InvalidOperationException(); buffer.Write(chunk, 0, count); }
        var command = LocalOwnerCommand.Parse(buffer.ToArray());
        await using var scope = app.Services.CreateAsyncScope();
        var result = await scope.ServiceProvider.GetRequiredService<LocalOwnerAdministration>().Execute(command, default);
        Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(result));
    }
    catch { Console.Error.WriteLine("Local owner administration failed. Check protected configuration and current revisions."); Environment.ExitCode = 1; }
    return;
}
app.UseManagedOAuth();
app.UseMobileRelay();
app.MapConnectionModules();
app.MapOAuthCredentialImports();
app.Run();
public partial class Program;
