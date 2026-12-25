// Copyright (c) The NATS Authors.
// Licensed under the Apache License, Version 2.0.

using System;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace NATS.Jwt.Internal;

/// <summary>
/// Reads a service latency sampling rate as the Go library writes it: a percentage, or the
/// string "headers" for 0. Writes a number, as before.
/// </summary>
internal class NatsSamplingRateConverter : JsonConverter<int>
{
    /// <inheritdoc />
    public override int Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.String)
        {
            if (string.Equals(reader.GetString(), "headers", StringComparison.OrdinalIgnoreCase))
            {
                return 0;
            }

            throw new JsonException("Expected a sampling percentage or \"headers\"");
        }

        if (reader.TokenType != JsonTokenType.Number)
        {
            throw new JsonException("Expected a sampling percentage or \"headers\"");
        }

        return reader.GetInt32();
    }

    /// <inheritdoc />
    public override void Write(Utf8JsonWriter writer, int value, JsonSerializerOptions options) => writer.WriteNumberValue(value);
}
