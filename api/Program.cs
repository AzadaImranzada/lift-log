// SkillSet API: accounts and saving each user's app data in PostgreSQL.
// The phone app never talks to the database directly; it only calls these endpoints.
// The database password is not in this repo. It is written into appsettings.Production.json
// on the server by the deploy workflow, from the GitHub secret DB_PASSWORD.

using System.Security.Claims;
using System.Security.Cryptography;
using System.Net;
using System.Net.Mail;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Npgsql;
using NpgsqlTypes;

var builder = WebApplication.CreateBuilder(args);

var connString = builder.Configuration.GetConnectionString("Db")
    ?? throw new InvalidOperationException("ConnectionStrings:Db is not set.");
var dataSource = NpgsqlDataSource.Create(connString);
builder.Services.AddSingleton(dataSource);

// Data is a few hundred KB at most; refuse anything far bigger.
const long MaxBody = 5_000_000;
builder.Services.Configure<IISServerOptions>(o => o.MaxRequestBodySize = MaxBody);
builder.WebHost.ConfigureKestrel(o => o.Limits.MaxRequestBodySize = MaxBody);

builder.Services.AddCors(o => o.AddDefaultPolicy(p => p
    .WithOrigins(
        "https://azadaimranzada.github.io", // current web version
        "capacitor://localhost",           // iPhone app
        "https://localhost",               // Android app
        "http://localhost")
    .AllowAnyHeader()
    .AllowAnyMethod()));

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(o =>
    {
        o.MapInboundClaims = false;
        o.TokenValidationParameters = new TokenValidationParameters
        {
            ValidIssuer = Tokens.Issuer,
            ValidAudience = Tokens.Audience,
            ValidateIssuerSigningKey = true,
            IssuerSigningKeyResolver = (_, _, _, _) =>
                Keys.Current is null ? Array.Empty<SecurityKey>() : new SecurityKey[] { Keys.Current },
            ClockSkew = TimeSpan.FromMinutes(2),
        };
    });
builder.Services.AddAuthorization();

// Sign-in and sign-up: at most 10 tries a minute from one address, to slow down password guessing.
builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    o.AddPolicy("auth", ctx => RateLimitPartition.GetFixedWindowLimiter(
        ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 10, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 }));
});

var app = builder.Build();

await Keys.TryInit(dataSource);

app.UseCors();
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();

const string Version = "2026-12-19.2";
var hasher = new PasswordHasher<object>();
var nobody = new object();

app.MapGet("/", () => Results.Text("SkillSet API " + Version));

app.MapGet("/health", async (NpgsqlDataSource ds) =>
{
    if (Keys.Current is null) await Keys.TryInit(ds);
    try
    {
        await using var c = await ds.OpenConnectionAsync();
        await using var cmd = new NpgsqlCommand("select 1", c);
        await cmd.ExecuteScalarAsync();
        return Results.Ok(new { ok = Keys.Current is not null, db = true, version = Version });
    }
    catch
    {
        return Results.Json(new { ok = false, db = false, version = Version }, statusCode: 503);
    }
});

var auth = app.MapGroup("/auth").RequireRateLimiting("auth");

auth.MapPost("/signup", async (Creds b, NpgsqlDataSource ds) =>
{
    if (Keys.Current is null && !await Keys.TryInit(ds)) return Unavailable();
    var email = NormEmail(b.Email);
    if (email is null) return Error("Enter a valid email address.", 400);
    if (b.Password is null || b.Password.Length < 8 || b.Password.Length > 200)
        return Error("Use a password of at least 8 characters.", 400);

    var id = Guid.NewGuid();
    var hash = hasher.HashPassword(nobody, b.Password);
    await using var c = await ds.OpenConnectionAsync();
    await using var cmd = new NpgsqlCommand(
        "insert into users (id, email, password_hash) values ($1, $2, $3) on conflict (email) do nothing", c);
    cmd.Parameters.AddWithValue(id);
    cmd.Parameters.AddWithValue(email);
    cmd.Parameters.AddWithValue(hash);
    if (await cmd.ExecuteNonQueryAsync() == 0)
        return Error("An account with this email already exists. Sign in instead.", 409);

    return Results.Ok(new { token = Tokens.Make(id), user = new { id, email } });
});

auth.MapPost("/signin", async (Creds b, NpgsqlDataSource ds) =>
{
    if (Keys.Current is null && !await Keys.TryInit(ds)) return Unavailable();
    var email = NormEmail(b.Email);
    const string wrong = "Email or password is wrong.";
    if (email is null || string.IsNullOrEmpty(b.Password)) return Error(wrong, 401);

    await using var c = await ds.OpenConnectionAsync();
    Guid id = Guid.Empty;
    string? hash = null;
    await using (var cmd = new NpgsqlCommand("select id, password_hash from users where email = $1", c))
    {
        cmd.Parameters.AddWithValue(email);
        await using var r = await cmd.ExecuteReaderAsync();
        if (await r.ReadAsync())
        {
            id = r.GetGuid(0);
            hash = r.IsDBNull(1) ? null : r.GetString(1);
        }
    }

    if (hash is null)
    {
        // Same amount of work as a real check, so a wrong email can't be told apart by timing.
        hasher.HashPassword(nobody, b.Password);
        return Error(wrong, 401);
    }

    var result = hasher.VerifyHashedPassword(nobody, hash, b.Password);
    if (result == PasswordVerificationResult.Failed) return Error(wrong, 401);
    if (result == PasswordVerificationResult.SuccessRehashNeeded)
    {
        await using var up = new NpgsqlCommand("update users set password_hash = $1 where id = $2", c);
        up.Parameters.AddWithValue(hasher.HashPassword(nobody, b.Password));
        up.Parameters.AddWithValue(id);
        await up.ExecuteNonQueryAsync();
    }

    return Results.Ok(new { token = Tokens.Make(id), user = new { id, email } });
});

// Password reset: a 6-digit code is emailed and is valid for 15 minutes and 5 tries.
// The answer is the same whether or not the email has an account, so nobody can use this to find out who is signed up.
auth.MapPost("/forgot", async (EmailOnly b, NpgsqlDataSource ds, IConfiguration cfg, ILogger<Program> log) =>
{
    var email = NormEmail(b.Email);
    if (email is null) return Error("Enter a valid email address.", 400);
    const string sent = "If an account exists for this email, we've sent a code to it.";

    await using var c = await ds.OpenConnectionAsync();
    Guid? id = null;
    await using (var cmd = new NpgsqlCommand("select id from users where email = $1", c))
    {
        cmd.Parameters.AddWithValue(email);
        if (await cmd.ExecuteScalarAsync() is Guid g) id = g;
    }
    if (id is null) return Results.Ok(new { message = sent });

    var code = RandomNumberGenerator.GetInt32(0, 1_000_000).ToString("D6");
    await using (var cmd = new NpgsqlCommand(
        "insert into password_resets (user_id, code_hash, expires_at, tries) values ($1, $2, now() + interval '15 minutes', 0) " +
        "on conflict (user_id) do update set code_hash = excluded.code_hash, expires_at = excluded.expires_at, tries = 0", c))
    {
        cmd.Parameters.AddWithValue(id.Value);
        cmd.Parameters.AddWithValue(CodeHash(id.Value, code));
        await cmd.ExecuteNonQueryAsync();
    }

    try
    {
        await Mail.Send(cfg, email, "Your SkillSet code: " + code,
            $"Your SkillSet password reset code is {code}\n\nIt works for 15 minutes. If you didn't ask for this, you can ignore this email.\n\nSkillSet");
    }
    catch (Exception e)
    {
        log.LogError(e, "Reset email failed");
        return Error("We couldn't send the email right now. Try again in a few minutes.", 503);
    }
    return Results.Ok(new { message = sent });
});

auth.MapPost("/reset", async (ResetBody b, NpgsqlDataSource ds) =>
{
    if (Keys.Current is null && !await Keys.TryInit(ds)) return Unavailable();
    var email = NormEmail(b.Email);
    const string bad = "That code is wrong or has expired. Ask for a new one.";
    if (email is null || string.IsNullOrWhiteSpace(b.Code)) return Error(bad, 400);
    if (b.Password is null || b.Password.Length < 8 || b.Password.Length > 200)
        return Error("Use a password of at least 8 characters.", 400);

    await using var c = await ds.OpenConnectionAsync();
    Guid id = Guid.Empty; byte[]? hash = null; var tries = 0; var expired = true;
    await using (var cmd = new NpgsqlCommand(
        "select u.id, r.code_hash, r.tries, r.expires_at < now() from users u join password_resets r on r.user_id = u.id where u.email = $1", c))
    {
        cmd.Parameters.AddWithValue(email);
        await using var r = await cmd.ExecuteReaderAsync();
        if (await r.ReadAsync()) { id = r.GetGuid(0); hash = r.GetFieldValue<byte[]>(1); tries = r.GetInt32(2); expired = r.GetBoolean(3); }
    }
    if (hash is null || expired || tries >= 5) return Error(bad, 400);

    if (!CryptographicOperations.FixedTimeEquals(hash, CodeHash(id, b.Code.Trim())))
    {
        await using var up = new NpgsqlCommand("update password_resets set tries = tries + 1 where user_id = $1", c);
        up.Parameters.AddWithValue(id);
        await up.ExecuteNonQueryAsync();
        return Error(bad, 400);
    }

    await using (var up = new NpgsqlCommand("update users set password_hash = $1 where id = $2", c))
    {
        up.Parameters.AddWithValue(hasher.HashPassword(nobody, b.Password));
        up.Parameters.AddWithValue(id);
        await up.ExecuteNonQueryAsync();
    }
    await using (var del = new NpgsqlCommand("delete from password_resets where user_id = $1", c))
    {
        del.Parameters.AddWithValue(id);
        await del.ExecuteNonQueryAsync();
    }
    return Results.Ok(new { token = Tokens.Make(id), user = new { id, email } });
});

app.MapGet("/me", async (ClaimsPrincipal u, NpgsqlDataSource ds) =>
{
    if (UserId(u) is not Guid id) return Results.Unauthorized();
    await using var c = await ds.OpenConnectionAsync();
    await using var cmd = new NpgsqlCommand("select email from users where id = $1", c);
    cmd.Parameters.AddWithValue(id);
    var email = await cmd.ExecuteScalarAsync();
    if (email is null) return Error("This account no longer exists.", 404);
    return Results.Ok(new { id, email = email as string });
}).RequireAuthorization();

app.MapGet("/data", async (ClaimsPrincipal u, NpgsqlDataSource ds) =>
{
    if (UserId(u) is not Guid id) return Results.Unauthorized();
    await using var c = await ds.OpenConnectionAsync();
    await using var cmd = new NpgsqlCommand("select data::text, updated_at from user_data where user_id = $1", c);
    cmd.Parameters.AddWithValue(id);
    await using var r = await cmd.ExecuteReaderAsync();
    if (!await r.ReadAsync()) return Results.Ok(new { data = (object?)null, updatedAt = (DateTime?)null });
    using var doc = JsonDocument.Parse(r.GetString(0));
    return Results.Ok(new { data = doc.RootElement.Clone(), updatedAt = r.GetFieldValue<DateTime>(1) });
}).RequireAuthorization();

app.MapPut("/data", async (DataBody b, ClaimsPrincipal u, NpgsqlDataSource ds) =>
{
    if (UserId(u) is not Guid id) return Results.Unauthorized();
    if (b.Data.ValueKind != JsonValueKind.Object) return Error("Nothing to save.", 400);
    await using var c = await ds.OpenConnectionAsync();
    await using var cmd = new NpgsqlCommand(
        "insert into user_data (user_id, data, updated_at) values ($1, $2, now()) " +
        "on conflict (user_id) do update set data = excluded.data, updated_at = now() " +
        "returning updated_at", c);
    cmd.Parameters.AddWithValue(id);
    cmd.Parameters.Add(new NpgsqlParameter { Value = b.Data.GetRawText(), NpgsqlDbType = NpgsqlDbType.Jsonb });
    try
    {
        var at = await cmd.ExecuteScalarAsync();
        return Results.Ok(new { updatedAt = at });
    }
    catch (PostgresException e) when (e.SqlState == PostgresErrorCodes.ForeignKeyViolation)
    {
        return Error("This account no longer exists.", 404);
    }
}).RequireAuthorization();

// Apple requires apps with accounts to let people delete their account from inside the app.
app.MapDelete("/account", async (ClaimsPrincipal u, NpgsqlDataSource ds) =>
{
    if (UserId(u) is not Guid id) return Results.Unauthorized();
    await using var c = await ds.OpenConnectionAsync();
    await using var cmd = new NpgsqlCommand("delete from users where id = $1", c);
    cmd.Parameters.AddWithValue(id);
    await cmd.ExecuteNonQueryAsync();
    return Results.Ok(new { deleted = true });
}).RequireAuthorization();

app.Run();

static Guid? UserId(ClaimsPrincipal u) =>
    Guid.TryParse(u.FindFirst("sub")?.Value, out var id) ? id : null;

static string? NormEmail(string? e)
{
    if (string.IsNullOrWhiteSpace(e)) return null;
    e = e.Trim().ToLowerInvariant();
    return e.Length <= 254 && Regex.IsMatch(e, @"^[^@\s]+@[^@\s]+\.[^@\s]+$") ? e : null;
}

static byte[] CodeHash(Guid id, string code) => SHA256.HashData(Encoding.UTF8.GetBytes(id.ToString("N") + ":" + code));

static IResult Error(string message, int status) => Results.Json(new { error = message }, statusCode: status);

static IResult Unavailable() =>
    Error("The server can't reach the database right now. Try again in a minute.", 503);

record Creds(string? Email, string? Password);
record EmailOnly(string? Email);
record ResetBody(string? Email, string? Code, string? Password);
record DataBody(JsonElement Data);

static class Tokens
{
    public const string Issuer = "skillset";
    public const string Audience = "skillset-app";

    public static string Make(Guid id) => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
    {
        Issuer = Issuer,
        Audience = Audience,
        Subject = new ClaimsIdentity(new[] { new Claim("sub", id.ToString()) }),
        Expires = DateTime.UtcNow.AddDays(60),
        SigningCredentials = new SigningCredentials(Keys.Current, SecurityAlgorithms.HmacSha256),
    });
}

// Creates the tables if they are missing, and loads the key that signs sign-in tokens.
// The key is made once, kept only in the database, and never leaves the server.
static class Keys
{
    public static SymmetricSecurityKey? Current { get; private set; }
    static readonly SemaphoreSlim Gate = new(1, 1);

    public static async Task<bool> TryInit(NpgsqlDataSource ds)
    {
        if (Current is not null) return true;
        await Gate.WaitAsync();
        try
        {
            if (Current is not null) return true;
            await using var c = await ds.OpenConnectionAsync();
            await using (var cmd = new NpgsqlCommand(Schema, c)) await cmd.ExecuteNonQueryAsync();
            await using (var ins = new NpgsqlCommand(
                "insert into server_keys (name, value) values ('jwt', $1) on conflict (name) do nothing", c))
            {
                ins.Parameters.AddWithValue(RandomNumberGenerator.GetBytes(64));
                await ins.ExecuteNonQueryAsync();
            }
            await using (var sel = new NpgsqlCommand("select value from server_keys where name = 'jwt'", c))
            {
                var key = (byte[])(await sel.ExecuteScalarAsync())!;
                Current = new SymmetricSecurityKey(key);
            }
            return true;
        }
        catch
        {
            return false;
        }
        finally
        {
            Gate.Release();
        }
    }

    const string Schema = """
        create table if not exists users (
            id uuid primary key,
            email text unique,
            password_hash text,
            apple_sub text unique,
            google_sub text unique,
            created_at timestamptz not null default now()
        );
        create table if not exists user_data (
            user_id uuid primary key references users (id) on delete cascade,
            data jsonb not null,
            updated_at timestamptz not null default now()
        );
        create table if not exists password_resets (
            user_id uuid primary key references users (id) on delete cascade,
            code_hash bytea not null,
            expires_at timestamptz not null,
            tries int not null default 0
        );
        create table if not exists server_keys (
            name text primary key,
            value bytea not null
        );
        """;
}

// Sends email from noreply@fitskillset.com through SmarterASP.net's mail server.
// The password comes from appsettings.Production.json (written by the deploy workflow from the SMTP_PASSWORD secret).
static class Mail
{
    public static async Task Send(IConfiguration cfg, string to, string subject, string body)
    {
        var from = cfg["Smtp:From"] ?? "noreply@fitskillset.com";
        using var client = new SmtpClient(cfg["Smtp:Host"] ?? "mail5019.site4now.net", int.Parse(cfg["Smtp:Port"] ?? "587"))
        {
            EnableSsl = true,
            Credentials = new NetworkCredential(cfg["Smtp:User"] ?? from, cfg["Smtp:Password"]),
            Timeout = 20000,
        };
        using var msg = new MailMessage(new MailAddress(from, "SkillSet"), new MailAddress(to))
        {
            Subject = subject,
            Body = body,
            BodyEncoding = Encoding.UTF8,
            SubjectEncoding = Encoding.UTF8,
        };
        await client.SendMailAsync(msg);
    }
}
