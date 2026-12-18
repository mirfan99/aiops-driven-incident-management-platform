function redact(tag, timestamp, record)
  local log = record["log"]
  if log ~= nil then
    log = string.gsub(log, "[Bb]earer%s+[%w%-%._~%+/]+=*", "Bearer [REDACTED]")
    record["log"] = log
    return 1, timestamp, record
  end
  return 0, timestamp, record
end
