// SkillSet API: accounts and saving each user's app data in PostgreSQL.
// The phone app never talks to the database directly; it only calls these endpoints.
// The database password is not in this repo. It is written into appsettings.Production.json
// on the server by the deploy workflow, from the GitHub secret DB_PASSWORD.

using System.Security.Claims;
using System.Security.Cryptography;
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

const string Version = "2026-12-19.1";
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

static IResult Error(string message, int status) => Results.Json(new { error = message }, statusCode: status);

static IResult Unavailable() =>
    Error("The server can't reach the database right now. Try again in a minute.", 503);

record Creds(string? Email, string? Password);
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
        create table if not exists server_keys (
            name text primary key,
            value bytea not null
        );
        """;
}
