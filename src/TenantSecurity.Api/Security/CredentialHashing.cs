using System.Security.Cryptography;
using System.Text;

namespace TenantSecurity.Api.Security;

public static class CredentialHashing
{
    private const int Iterations = 100_000;
    private const int HashSize = 32;
    private const int SaltSize = 16;

    public static (string KeyId, string KeyPrefix, string PlaintextSecret, string SecretHash) GenerateSecret(string organizationId)
    {
        var shortOrg = organizationId.Replace("org-plural-", "", StringComparison.OrdinalIgnoreCase);
        if (shortOrg.Length > 10)
        {
            shortOrg = shortOrg[..10];
        }

        var keyIdBytes = RandomNumberGenerator.GetBytes(4);
        var secretBytes = RandomNumberGenerator.GetBytes(24);
        var keyId = Convert.ToHexString(keyIdBytes).ToLowerInvariant();
        var secretToken = Base64UrlEncode(secretBytes);
        var prefix = $"vp_{shortOrg}_{keyId}";
        var plaintext = $"{prefix}.{secretToken}";
        var hash = HashSecret(plaintext);
        return (keyId, prefix, plaintext, hash);
    }

    public static string HashSecret(string plaintextSecret)
    {
        var salt = RandomNumberGenerator.GetBytes(SaltSize);
        var hash = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(plaintextSecret),
            salt,
            Iterations,
            HashAlgorithmName.SHA256,
            HashSize);
        return $"v1${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
    }

    public static bool VerifySecret(string plaintextSecret, string storedHash)
    {
        var parts = storedHash.Split('$');
        if (parts.Length != 3 || parts[0] != "v1")
        {
            return false;
        }

        var salt = Convert.FromBase64String(parts[1]);
        var expectedHash = Convert.FromBase64String(parts[2]);
        var actualHash = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(plaintextSecret),
            salt,
            Iterations,
            HashAlgorithmName.SHA256,
            expectedHash.Length);

        return CryptographicOperations.FixedTimeEquals(actualHash, expectedHash);
    }

    public static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
}
