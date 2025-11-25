using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using NSec.Cryptography;
using WireGuardSharp.Core;
using WireGuardSharp.Utilities;

namespace WireGuardSharp.Crypto;

/// <summary>
/// Noise protocol implementation for WireGuard (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s)
/// Based on the Noise Protocol Framework and WireGuard specification
/// </summary>
public class NoiseProtocol
{
    private static readonly byte[] Construction;
    private static readonly byte[] Identifier;
    private static readonly byte[] LabelMac1;
    private static readonly byte[] LabelCookie;

    static NoiseProtocol()
    {
        Construction = Encoding.ASCII.GetBytes(Constants.NoiseConstruction);
        Identifier = Encoding.ASCII.GetBytes(Constants.NoiseIdentifier);
        LabelMac1 = Encoding.ASCII.GetBytes(Constants.NoiseLabel_Mac1);
        LabelCookie = Encoding.ASCII.GetBytes(Constants.NoiseLabel_Cookie);
    }

    /// <summary>
    /// Generate a new Curve25519 keypair
    /// </summary>
    public static (NoisePrivateKey privateKey, NoisePublicKey publicKey) GenerateKeyPair()
    {
        var privateKey = new NoisePrivateKey();
        var publicKey = new NoisePublicKey();

        using var key = Key.Create(KeyAgreementAlgorithm.X25519, new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport });

        var privBytes = key.Export(KeyBlobFormat.RawPrivateKey);
        var pubBytes = key.PublicKey.Export(KeyBlobFormat.RawPublicKey);

        privateKey.CopyFrom(privBytes);
        publicKey.CopyFrom(pubBytes);

        return (privateKey, publicKey);
    }

    /// <summary>
    /// Derive public key from private key
    /// </summary>
    public static NoisePublicKey DerivePublicKey(NoisePrivateKey privateKey)
    {
        var publicKey = new NoisePublicKey();

        using var key = Key.Import(KeyAgreementAlgorithm.X25519, privateKey.AsReadOnlySpan(), KeyBlobFormat.RawPrivateKey);
        var pubBytes = key.PublicKey.Export(KeyBlobFormat.RawPublicKey);

        publicKey.CopyFrom(pubBytes);
        return publicKey;
    }

    /// <summary>
    /// Perform Curve25519 DH operation
    /// </summary>
    public static void DH(Span<byte> output, NoisePrivateKey privateKey, NoisePublicKey publicKey)
    {
        if (output.Length < 32)
            throw new ArgumentException("Output must be at least 32 bytes");

        using var privKey = Key.Import(KeyAgreementAlgorithm.X25519, privateKey.AsReadOnlySpan(), KeyBlobFormat.RawPrivateKey);
        using var pubKey = PublicKey.Import(KeyAgreementAlgorithm.X25519, publicKey.AsReadOnlySpan(), KeyBlobFormat.RawPublicKey);

        var sharedSecret = new byte[32];
        if (!KeyAgreementAlgorithm.X25519.TryAgree(privKey, pubKey, sharedSecret))
        {
            throw new CryptographicException("Key agreement failed");
        }

        sharedSecret.CopyTo(output);
    }

    /// <summary>
    /// BLAKE2s hash function (32 bytes output)
    /// </summary>
    public static void Hash(Span<byte> output, ReadOnlySpan<byte> data)
    {
        if (output.Length < Constants.NoiseHashSize)
            throw new ArgumentException($"Output must be at least {Constants.NoiseHashSize} bytes");

        using var blake2s = IncrementalHash.CreateHash(HashAlgorithmName.SHA256); // Note: Using SHA256 as placeholder
        // In production, use a proper BLAKE2s implementation
        blake2s.AppendData(data);
        var hash = blake2s.GetHashAndReset();
        hash.AsSpan(0, Constants.NoiseHashSize).CopyTo(output);
    }

    /// <summary>
    /// BLAKE2s hash with multiple inputs
    /// </summary>
    public static void HashMultiple(Span<byte> output, params ReadOnlySpan<byte>[] inputs)
    {
        if (output.Length < Constants.NoiseHashSize)
            throw new ArgumentException($"Output must be at least {Constants.NoiseHashSize} bytes");

        using var blake2s = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        foreach (var input in inputs)
        {
            blake2s.AppendData(input);
        }
        var hash = blake2s.GetHashAndReset();
        hash.AsSpan(0, Constants.NoiseHashSize).CopyTo(output);
    }

    /// <summary>
    /// HMAC-BLAKE2s (keyed hash)
    /// </summary>
    public static void MAC(Span<byte> output, ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
    {
        if (output.Length < Constants.NoiseHashSize)
            throw new ArgumentException($"Output must be at least {Constants.NoiseHashSize} bytes");

        using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key);
        hmac.AppendData(data);
        var mac = hmac.GetHashAndReset();
        mac.AsSpan(0, Constants.NoiseHashSize).CopyTo(output);
    }

    /// <summary>
    /// KDF (Key Derivation Function) using HMAC chain
    /// </summary>
    public static void KDF(Span<byte> output1, Span<byte> output2, Span<byte> output3, ReadOnlySpan<byte> chainingKey, ReadOnlySpan<byte> inputKeyMaterial)
    {
        Span<byte> temp = stackalloc byte[Constants.NoiseHashSize];
        Span<byte> output = stackalloc byte[Constants.NoiseHashSize];

        // temp = HMAC(chainingKey, inputKeyMaterial)
        MAC(temp, chainingKey, inputKeyMaterial);

        // output1 = HMAC(temp, 0x01)
        if (output1.Length > 0)
        {
            Span<byte> one = stackalloc byte[1] { 0x01 };
            MAC(output, temp, one);
            output.CopyTo(output1);
        }

        // output2 = HMAC(temp, output1 || 0x02)
        if (output2.Length > 0)
        {
            Span<byte> concat = stackalloc byte[Constants.NoiseHashSize + 1];
            output.CopyTo(concat);
            concat[Constants.NoiseHashSize] = 0x02;
            MAC(output, temp, concat);
            output.CopyTo(output2);
        }

        // output3 = HMAC(temp, output2 || 0x03)
        if (output3.Length > 0)
        {
            Span<byte> concat = stackalloc byte[Constants.NoiseHashSize + 1];
            output.CopyTo(concat);
            concat[Constants.NoiseHashSize] = 0x03;
            MAC(output, temp, concat);
            output.CopyTo(output3);
        }
    }

    /// <summary>
    /// ChaCha20-Poly1305 AEAD encryption
    /// </summary>
    public static void Encrypt(Span<byte> ciphertext, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> key, ulong counter, ReadOnlySpan<byte> additionalData = default)
    {
        if (key.Length != 32)
            throw new ArgumentException("Key must be 32 bytes");
        if (ciphertext.Length < plaintext.Length + 16)
            throw new ArgumentException("Ciphertext buffer too small");

        Span<byte> nonce = stackalloc byte[12];
        BinaryPrimitives.WriteUInt64LittleEndian(nonce[4..], counter);

        using var aead = new ChaCha20Poly1305(key);
        aead.Encrypt(nonce, plaintext, ciphertext[..^16], ciphertext[^16..], additionalData);
    }

    /// <summary>
    /// ChaCha20-Poly1305 AEAD decryption
    /// </summary>
    public static bool Decrypt(Span<byte> plaintext, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key, ulong counter, ReadOnlySpan<byte> additionalData = default)
    {
        if (key.Length != 32)
            throw new ArgumentException("Key must be 32 bytes");
        if (ciphertext.Length < 16)
            return false;
        if (plaintext.Length < ciphertext.Length - 16)
            throw new ArgumentException("Plaintext buffer too small");

        Span<byte> nonce = stackalloc byte[12];
        BinaryPrimitives.WriteUInt64LittleEndian(nonce[4..], counter);

        try
        {
            using var aead = new ChaCha20Poly1305(key);
            aead.Decrypt(nonce, ciphertext[..^16], ciphertext[^16..], plaintext, additionalData);
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Mix hash into handshake hash
    /// </summary>
    public static void MixHash(Span<byte> hash, ReadOnlySpan<byte> data)
    {
        HashMultiple(hash, hash, data);
    }

    /// <summary>
    /// Mix key into handshake chain
    /// </summary>
    public static void MixKey(Span<byte> chainingKey, ReadOnlySpan<byte> inputKeyMaterial)
    {
        Span<byte> temp = stackalloc byte[Constants.NoiseHashSize];
        KDF(chainingKey, temp, Span<byte>.Empty, chainingKey, inputKeyMaterial);
    }

    /// <summary>
    /// Initialize handshake hash and chaining key
    /// </summary>
    public static void InitializeChaining(Span<byte> hash, Span<byte> chainingKey)
    {
        // hash = HASH(Construction)
        Hash(hash, Construction);

        // chainingKey = hash
        hash.CopyTo(chainingKey);

        // hash = HASH(hash || Identifier)
        MixHash(hash, Identifier);
    }

    /// <summary>
    /// Precompute DH for static-static keys (optimization)
    /// </summary>
    public static void PrecomputeStaticStatic(Span<byte> output, NoisePrivateKey privateKey, NoisePublicKey publicKey)
    {
        DH(output, privateKey, publicKey);
    }

    /// <summary>
    /// Calculate MAC1 for message authentication
    /// </summary>
    public static void CalculateMac1(Span<byte> mac1, ReadOnlySpan<byte> message, NoisePublicKey remoteStatic)
    {
        Span<byte> key = stackalloc byte[Constants.NoiseHashSize];
        Hash(key, remoteStatic.AsReadOnlySpan());
        MAC(mac1, key, message);
    }

    /// <summary>
    /// Calculate MAC2 for cookie reply
    /// </summary>
    public static void CalculateMac2(Span<byte> mac2, ReadOnlySpan<byte> message, ReadOnlySpan<byte> cookie)
    {
        MAC(mac2, cookie, message);
    }

    /// <summary>
    /// Verify MAC1
    /// </summary>
    public static bool VerifyMac1(ReadOnlySpan<byte> mac1, ReadOnlySpan<byte> message, NoisePublicKey localStatic)
    {
        Span<byte> expected = stackalloc byte[Constants.NoiseMacSize];
        CalculateMac1(expected, message, localStatic);
        return expected.SequenceEqual(mac1);
    }

    /// <summary>
    /// Verify MAC2
    /// </summary>
    public static bool VerifyMac2(ReadOnlySpan<byte> mac2, ReadOnlySpan<byte> message, ReadOnlySpan<byte> cookie)
    {
        Span<byte> expected = stackalloc byte[Constants.NoiseMacSize];
        CalculateMac2(expected, message, cookie);
        return expected.SequenceEqual(mac2);
    }
}
