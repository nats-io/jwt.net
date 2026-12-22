// Copyright (c) The NATS Authors.
// Licensed under the Apache License, Version 2.0.

using System.Text.Json;
using NATS.Jwt.Models;
using Xunit;

namespace NATS.Jwt.Tests.Models;

public class NatsMsgTraceTests
{
    [Theory]
    [InlineData("{\"dest\":\"t\",\"sampling\":25}", "25")]
    [InlineData("{\"dest\":\"t\",\"sampling\":\"25\"}", "25")]
    [InlineData("{\"dest\":\"t\"}", null)]
    public void Sampling_reads_a_number_or_a_string(string json, string expected)
    {
        // The Go library writes the trace sampling rate as a JSON number.
        var trace = JsonSerializer.Deserialize<NatsMsgTrace>(json);
        Assert.Equal(expected, trace.Sampling);
    }

    [Theory]
    [InlineData("25", "{\"dest\":\"t\",\"sampling\":25}")]
    [InlineData("x", "{\"dest\":\"t\",\"sampling\":\"x\"}")]
    [InlineData(null, "{\"dest\":\"t\"}")]
    public void Sampling_writes_a_whole_number_as_a_number(string sampling, string expected)
    {
        var json = JsonSerializer.Serialize(new NatsMsgTrace { Destination = "t", Sampling = sampling });
        Assert.Equal(expected, json);
    }

    [Fact]
    public void Sampling_refuses_other_json()
    {
        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<NatsMsgTrace>("{\"sampling\":true}"));
    }
}
