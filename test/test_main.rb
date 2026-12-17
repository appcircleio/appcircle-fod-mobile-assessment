# frozen_string_literal: true

# ─── Coverage (must start before loading main.rb) ─────────────────────────────
unless defined?(Coverage) && Coverage.running?
  require 'coverage'
  Coverage.start
end

# ─── Dependencies ─────────────────────────────────────────────────────────────
require 'rspec'
require 'rspec/core/formatters/base_formatter'
require 'json'
require 'net/http'
require 'open3'
require 'fileutils'
require 'tmpdir'

MAIN_RB = File.expand_path('../main.rb', __dir__)

require MAIN_RB

# ─── Custom Formatter ─────────────────────────────────────────────────────────
class ReadableFormatter < RSpec::Core::Formatters::BaseFormatter
  RSpec::Core::Formatters.register(
    self,
    :example_group_started,
    :example_group_finished,
    :example_passed,
    :example_failed,
    :example_pending,
    :dump_summary
  )

  PASS  = "\e[32;1m[ PASS ]\e[0m"
  FAIL  = "\e[31;1m[ FAIL ]\e[0m"
  ERROR = "\e[31;1m[ERROR ]\e[0m"
  SKIP  = "\e[33;1m[ SKIP ]\e[0m"

  DIVIDER     = "\e[90m#{'─' * 72}\e[0m"
  DIVIDER_FAT = "\e[90m#{'═' * 72}\e[0m"

  def initialize(output)
    super
    @depth    = 0
    @failures = []
    @counts   = { passed: 0, failed: 0, pending: 0 }
  end

  # Top-level describe groups cycle through distinct colors
  GROUP_COLORS = [
    "\e[34;1m",  # bold blue
    "\e[35;1m",  # bold magenta
    "\e[36;1m",  # bold cyan
    "\e[33;1m",  # bold yellow
  ].freeze

  def example_group_started(notification)
    group = notification.group
    if group.parent_groups.size <= 1
      output.puts if @depth.zero?
      color = GROUP_COLORS[@depth % GROUP_COLORS.size]
      output.puts "  #{color}#{group.description}\e[0m"
    else
      output.puts "    #{'  ' * (@depth - 1)}\e[90m▸ \e[0m\e[37m#{group.description}\e[0m"
    end
    @depth += 1
  end

  def example_group_finished(_notification)
    @depth -= 1 if @depth > 0
  end

  def example_passed(notification)
    @counts[:passed] += 1
    print_example(PASS, notification.example)
  end

  def example_failed(notification)
    @counts[:failed] += 1
    ex    = notification.example
    exc   = ex.execution_result.exception
    badge = exc.is_a?(RSpec::Expectations::ExpectationNotMetError) ? FAIL : ERROR
    print_example(badge, ex)
    @failures << notification
  end

  def example_pending(notification)
    @counts[:pending] += 1
    ex = notification.example
    output.puts "    #{'  ' * [0, @depth - 1].max}#{SKIP}  #{ex.description}"
  end

  def dump_summary(notification)
    output.puts
    output.puts DIVIDER_FAT

    unless @failures.empty?
      output.puts "\n  \e[1;31mFailures:\e[0m\n"
      @failures.each_with_index do |n, i|
        ex  = n.example
        exc = ex.execution_result.exception
        output.puts "  \e[1m#{i + 1}) #{ex.full_description}\e[0m"
        exc.message.lines.first(6).each do |line|
          output.puts "     \e[31m#{line.rstrip}\e[0m"
        end
        output.puts "     \e[90m# #{ex.location}\e[0m"
        output.puts
      end
      output.puts DIVIDER
    end

    t   = notification.examples.size
    p   = @counts[:passed]
    f   = @counts[:failed]
    s   = @counts[:pending]
    sec = format('%.3fs', notification.duration)

    parts = ["\e[32m#{p} passed\e[0m"]
    parts << "\e[31m#{f} failed\e[0m"  if f > 0
    parts << "\e[33m#{s} pending\e[0m" if s > 0

    overall = f.zero? ? "\e[32;1m✔  All #{t} tests passed\e[0m" : "\e[31;1m✖  #{f} of #{t} tests failed\e[0m"
    output.puts "\n  #{overall}"
    output.puts "  #{parts.join('  |  ')}  \e[90m(#{sec})\e[0m"
    output.puts DIVIDER_FAT
  end

  private

  def print_example(badge, example)
    indent = '  ' * [0, @depth - 1].max
    time   = format('%.3fs', example.execution_result.run_time)
    output.puts "    #{indent}#{badge}  #{example.description}  \e[90m(#{time})\e[0m"
  end
end

# ─── Helpers ──────────────────────────────────────────────────────────────────

REQUIRED_ENV_KEYS = %w[
  AC_FOD_CLIENT_ID
  AC_FOD_CLIENT_SECRET
  AC_FOD_CLIENT_DATACENTER
  HTTP_PROXY
  AC_FOD_ENTITLEMENT_ID
  AC_FOD_RELEASE_ID
  AC_FOD_FRAMEWORK_TYPE
  AC_FOD_PLATFORM_TYPE
  AC_FOD_ASSESSMENT_TYPE
  AC_FOD_FILE_PATH
].freeze

BASE_URL = 'https://api.ams.fortify.com'

# Build a real Net::HTTPResponse of the given class with a preloaded body,
# so no socket is ever read.
def http_response(klass, code, body)
  res = klass.new('1.1', code, '')
  res.instance_variable_set(:@body, body)
  res.instance_variable_set(:@read, true)
  res
end

# Temporarily set (or unset, with nil) ENV keys for the duration of a block.
def with_env(vars)
  saved = vars.keys.to_h { |k| [k, ENV[k]] }
  vars.each { |k, v| v.nil? ? ENV.delete(k) : ENV[k] = v }
  yield
ensure
  saved.each { |k, v| v.nil? ? ENV.delete(k) : ENV[k] = v }
end

# A file that, when preloaded into the child via RUBYOPT, makes any HTTP
# connection attempt fail loudly instead of reaching the network.
def network_guard(dir)
  path = File.join(dir, 'no_network.rb')
  File.write(path, <<~RUBY)
    require 'net/http'
    class Net::HTTP
      def self.start(*) = raise('network access disabled in tests')
    end
  RUBY
  path
end

# Run main.rb in a subprocess with the given ENV hash.
# A nil value unsets the variable in the child.
def run_main(env, guard)
  clean_env = {
    'http_proxy' => nil,
    'RUBYOPT' => "-r#{guard}"
  }.merge(REQUIRED_ENV_KEYS.to_h { |k| [k, nil] }).merge(env)
  Open3.capture3(clean_env, "ruby #{MAIN_RB}")
end

# ─── Tests ────────────────────────────────────────────────────────────────────

RSpec.describe '#get_base_url' do
  # main.rb interpolates an undefined local `dc` instead of the `datacenter`
  # argument, so every call currently raises NameError. These examples pin the
  # existing behaviour; main.rb is intentionally left unchanged.
  it 'raises NameError for a commercial datacenter (known defect: undefined `dc`)' do
    expect { get_base_url('ams') }.to raise_error(NameError, /dc/)
  end

  it "raises NameError for the 'fed' datacenter (known defect: undefined `dc`)" do
    expect { get_base_url('fed') }.to raise_error(NameError, /dc/)
  end

  it 'raises NameError for a nil datacenter' do
    expect { get_base_url(nil) }.to raise_error(NameError, /dc/)
  end

  it 'raises NameError for an empty datacenter' do
    expect { get_base_url('') }.to raise_error(NameError, /dc/)
  end
end

# ─────────────────────────────────────────────────────────────────────────────

RSpec.describe '#client' do
  it 'builds the client hash from ENV' do
    allow(self).to receive(:get_base_url).with('ams').and_return(BASE_URL)
    with_env('AC_FOD_CLIENT_ID' => 'id', 'AC_FOD_CLIENT_SECRET' => 'secret',
             'AC_FOD_CLIENT_DATACENTER' => 'ams') do
      expect(client).to eq(
        client_id: 'id',
        client_secret: 'secret',
        base_url: BASE_URL,
        grant_type: 'client_credentials',
        scope: 'start-scans'
      )
    end
  end

  it 'returns nil credentials when ENV is missing' do
    allow(self).to receive(:get_base_url).with(nil).and_return(BASE_URL)
    with_env('AC_FOD_CLIENT_ID' => nil, 'AC_FOD_CLIENT_SECRET' => nil,
             'AC_FOD_CLIENT_DATACENTER' => nil) do
      expect(client).to include(client_id: nil, client_secret: nil)
    end
  end

  it 'propagates the error raised by get_base_url' do
    with_env('AC_FOD_CLIENT_DATACENTER' => 'ams') do
      expect { client }.to raise_error(NameError)
    end
  end
end

# ─────────────────────────────────────────────────────────────────────────────

RSpec.describe '#build_http_client' do
  around { |ex| with_env('http_proxy' => nil, 'HTTP_PROXY' => nil) { ex.run } }

  it 'returns Net::HTTP when no proxy is configured' do
    expect(build_http_client).to eq(Net::HTTP)
  end

  it 'returns a proxy class when HTTP_PROXY is set' do
    with_env('HTTP_PROXY' => 'http://proxy.local:3128') do
      klass = build_http_client
      expect(klass.proxy_class?).to be(true)
      expect(klass.proxy_address).to eq('proxy.local')
      expect(klass.proxy_port).to eq(3128)
    end
  end

  it 'prefers lowercase http_proxy over HTTP_PROXY' do
    with_env('http_proxy' => 'http://lower.local:1', 'HTTP_PROXY' => 'http://upper.local:2') do
      expect(build_http_client.proxy_address).to eq('lower.local')
    end
  end

  it 'returns a proxy class without host when HTTP_PROXY is empty' do
    with_env('HTTP_PROXY' => '') do
      expect(build_http_client.proxy_address).to be_nil
    end
  end

  it 'raises URI::InvalidURIError for a malformed proxy URL' do
    with_env('HTTP_PROXY' => 'http://bad host:80') do
      expect { build_http_client }.to raise_error(URI::InvalidURIError)
    end
  end
end

# ─────────────────────────────────────────────────────────────────────────────

RSpec.describe '#authentication' do
  let(:fod_client) do
    { client_id: 'id', client_secret: 's3cr3t', base_url: BASE_URL,
      grant_type: 'client_credentials', scope: 'start-scans' }
  end

  it 'posts the encoded form to /oauth/token and returns the parsed body' do
    body = { 'access_token' => 'tok', 'token_type' => 'Bearer' }
    expect(self).to receive(:post)
      .with("#{BASE_URL}/oauth/token",
            'client_id=id&client_secret=s3cr3t&grant_type=client_credentials&scope=start-scans',
            { 'Accept' => 'application/json' })
      .and_return(http_response(Net::HTTPOK, '200', body.to_json))
    expect(authentication(fod_client)).to eq(body)
  end

  it 'sends empty values when credentials are nil' do
    expect(self).to receive(:post)
      .with(anything, 'client_id&client_secret&grant_type&scope', anything)
      .and_return(http_response(Net::HTTPOK, '200', '{}'))
    expect(authentication({})).to eq({})
  end

  it 'throws Authentication Error on a non-success response' do
    allow(self).to receive(:post).and_return(http_response(Net::HTTPUnauthorized, '401', ''))
    expect { authentication(fod_client) }.to raise_error(UncaughtThrowError, /Authentication Error/)
  end
end

# ─────────────────────────────────────────────────────────────────────────────

RSpec.describe '#get' do
  let(:http)       { double('http') }
  let(:http_class) { double('http_class') }
  let(:response)   { http_response(Net::HTTPOK, '200', '{}') }

  before { allow(self).to receive(:build_http_client).and_return(http_class) }

  it 'opens a connection to host/port and GETs path with query' do
    expect(http_class).to receive(:start).with('api.example.com', 443).and_yield(http)
    expect(http).to receive(:get).with('/a/b?x=1', { 'H' => 'v' }).and_return(response)
    expect(get('https://api.example.com/a/b?x=1', { 'H' => 'v' })).to be(response)
  end

  it 'GETs only the path when there is no query' do
    allow(http_class).to receive(:start).and_yield(http)
    expect(http).to receive(:get).with('/a', {}).and_return(response)
    expect(get('https://api.example.com/a', {})).to be(response)
  end

  it 'raises NoMethodError for a nil url' do
    expect { get(nil, {}) }.to raise_error(NoMethodError)
  end

  it 'propagates connection errors' do
    allow(http_class).to receive(:start).and_raise(Errno::ECONNREFUSED)
    expect { get('https://api.example.com/a', {}) }.to raise_error(Errno::ECONNREFUSED)
  end
end

# ─────────────────────────────────────────────────────────────────────────────

RSpec.describe '#post' do
  let(:http)       { double('http') }
  let(:http_class) { double('http_class') }
  let(:response)   { http_response(Net::HTTPOK, '200', '{}') }

  before { allow(self).to receive(:build_http_client).and_return(http_class) }

  it 'opens a connection to host/port and POSTs data to path with query' do
    expect(http_class).to receive(:start).with('api.example.com', 8443).and_yield(http)
    expect(http).to receive(:post).with('/p?q=2', 'payload', { 'H' => 'v' }).and_return(response)
    expect(post('https://api.example.com:8443/p?q=2', 'payload', { 'H' => 'v' })).to be(response)
  end

  it 'POSTs nil data unchanged' do
    allow(http_class).to receive(:start).and_yield(http)
    expect(http).to receive(:post).with('/p', nil, {}).and_return(response)
    expect(post('https://api.example.com/p', nil, {})).to be(response)
  end

  it 'raises URI::InvalidURIError for a nil url' do
    expect { post(nil, '', {}) }.to raise_error(URI::InvalidURIError)
  end

  it 'propagates connection errors' do
    allow(http_class).to receive(:start).and_raise(Errno::ECONNREFUSED)
    expect { post('https://api.example.com/p', '', {}) }.to raise_error(Errno::ECONNREFUSED)
  end
end

# ─────────────────────────────────────────────────────────────────────────────

RSpec.describe '#assessment_types' do
  let(:fod_client) { { base_url: BASE_URL } }
  let(:auth)       { { 'token_type' => 'Bearer', 'access_token' => 'tok' } }

  it 'GETs the assessment-types endpoint and returns the parsed body' do
    body = { 'items' => [{ 'assessmentTypeId' => 1 }] }
    expect(self).to receive(:get)
      .with("#{BASE_URL}/api/v3/releases/42/assessment-types?scanType=Mobile",
            { 'Accept' => 'application/json', 'Authorization' => 'Bearer tok' })
      .and_return(http_response(Net::HTTPOK, '200', body.to_json))
    expect(assessment_types(fod_client, auth, '42', 'Mobile')).to eq(body)
  end

  it 'builds the url and header with empty segments for nil inputs' do
    expect(self).to receive(:get)
      .with("#{BASE_URL}/api/v3/releases//assessment-types?scanType=",
            { 'Accept' => 'application/json', 'Authorization' => ' ' })
      .and_return(http_response(Net::HTTPOK, '200', '{}'))
    expect(assessment_types(fod_client, {}, nil, nil)).to eq({})
  end

  it 'raises JSON::ParserError for a non-JSON response' do
    allow(self).to receive(:get).and_return(http_response(Net::HTTPInternalServerError, '500', 'oops'))
    expect { assessment_types(fod_client, auth, '42', 'Mobile') }.to raise_error(JSON::ParserError)
  end
end

# ─────────────────────────────────────────────────────────────────────────────

RSpec.describe '#upload_chunk' do
  let(:auth) { { 'token_type' => 'Bearer', 'access_token' => 'tok' } }
  let(:env) do
    { 'AC_FOD_ENTITLEMENT_ID' => '7', 'AC_FOD_RELEASE_ID' => '42',
      'AC_FOD_FRAMEWORK_TYPE' => 'Android', 'AC_FOD_PLATFORM_TYPE' => 'Phone' }
  end
  let(:headers) do
    { 'Accept' => 'application/json', 'Authorization' => 'Bearer tok',
      'Content-Type' => 'application/octet-stream' }
  end

  before do
    allow(self).to receive(:client).and_return(base_url: BASE_URL)
    allow($stdout).to receive(:puts)
  end

  around { |ex| with_env(env) { ex.run } }

  it 'POSTs the chunk to start-scan with every query parameter and returns the parsed body' do
    expected_url = "#{BASE_URL}/api/v3/releases/42/mobile-scans/start-scan" \
                   '?assessmentTypeId=3&entitlementFrequencyType=SingleScan&entitlementId=7' \
                   '&fragNo=0&frameworkType=Android&isRemediationScan=false&offset=0' \
                   '&platformType=Phone&releaseId=42&startDate=2024-01-02 03:04' \
                   '&timeZone=GMT Standard Time'
    expect(self).to receive(:post).with(expected_url, 'bytes', headers)
                                  .and_return(http_response(Net::HTTPOK, '200', '{"scanId":9}'))
    result = upload_chunk(auth, 'bytes', '2024-01-02 03:04', 3, 'SingleScan', 'false', 0, 0)
    expect(result).to eq('scanId' => 9)
  end

  it 'leaves ENV-derived parameters empty when ENV is missing' do
    with_env(env.transform_values { nil }) do
      expect(self).to receive(:post)
        .with(a_string_including('/releases//mobile-scans', 'entitlementId=&', 'frameworkType=&',
                                 'platformType=&', 'releaseId=&'), nil, headers)
        .and_return(http_response(Net::HTTPOK, '200', '{}'))
      expect(upload_chunk(auth, nil, '', 3, 'SingleScan', 'false', -1, 0)).to eq({})
    end
  end

  it 'raises JSON::ParserError for a non-JSON response' do
    allow(self).to receive(:post).and_return(http_response(Net::HTTPBadGateway, '502', '<html>'))
    expect { upload_chunk(auth, 'b', 'd', 3, 'f', 'false', 0, 0) }.to raise_error(JSON::ParserError)
  end
end

# ─────────────────────────────────────────────────────────────────────────────

RSpec.describe '#upload' do
  let(:tmpdir) { Dir.mktmpdir('fod_upload_test') }
  let(:auth)   { { 'token_type' => 'Bearer', 'access_token' => 'tok' } }
  let(:mb)     { 1024 * 1024 }
  let(:calls)  { [] }

  before do
    allow($stdout).to receive(:puts)
    allow(self).to receive(:upload_chunk) do |_auth, data, _date, _id, _freq, _rem, frag_no, offset|
      calls << [data&.bytesize, frag_no, offset]
      { 'scanId' => 99 }
    end
  end

  after { FileUtils.rm_rf(tmpdir) }

  def write_file(size)
    path = File.join(tmpdir, 'app.apk')
    File.binwrite(path, 'a' * size)
    path
  end

  it 'uploads a small file as a single final chunk (fragNo -1)' do
    upload(auth, write_file(10), 3, 'SingleScan', 'false')
    expect(calls).to eq([[10, -1, 0]])
  end

  it 'splits a large file into 1 MB chunks and marks the last one with fragNo -1' do
    upload(auth, write_file((2 * mb) + 5), 3, 'SingleScan', 'false')
    expect(calls).to eq([[mb, 0, 0], [mb, 1, mb], [5, -1, 2 * mb]])
  end

  it 'passes a UTC start date and the given id/frequency/remediation to every chunk' do
    upload(auth, write_file(1), 3, 'Subscription', 'true')
    expect(self).to have_received(:upload_chunk)
      .with(auth, 'a', /\A\d{4}-\d{2}-\d{2} \d{2}:\d{2}\z/, 3, 'Subscription', 'true', -1, 0)
  end

  it 'reports the scan id once the final chunk is submitted' do
    expect($stdout).to receive(:puts).with('Mobile scan submitted. Scan ID: 99')
    upload(auth, write_file(1), 3, 'SingleScan', 'false')
  end

  it 'sends a single nil chunk for an empty file' do
    upload(auth, write_file(0), 3, 'SingleScan', 'false')
    expect(calls).to eq([[nil, -1, 0]])
  end

  it 'throws an upload error when the file does not exist' do
    expect { upload(auth, File.join(tmpdir, 'missing.apk'), 3, 'SingleScan', 'false') }
      .to raise_error(UncaughtThrowError, /Error during upload/)
  end

  it 'throws an upload error for a nil path' do
    expect { upload(auth, nil, 3, 'SingleScan', 'false') }
      .to raise_error(UncaughtThrowError, /Error during upload/)
  end

  it 'throws an upload error when a chunk upload fails' do
    allow(self).to receive(:upload_chunk).and_raise(JSON::ParserError, 'bad body')
    expect { upload(auth, write_file(1), 3, 'SingleScan', 'false') }
      .to raise_error(UncaughtThrowError, /Error during upload bad body/)
  end
end

# ─────────────────────────────────────────────────────────────────────────────

# main.rb performs no explicit ENV validation: with any required variable
# missing or empty the run fails at the first unguarded step, which today is
# the NameError in get_base_url (undefined `dc`). These examples assert the
# non-zero exit and that stderr message. A RUBYOPT preload blocks Net::HTTP so
# the child can never reach the network.
RSpec.describe 'ENV validation' do
  let(:tmpdir) { Dir.mktmpdir('fod_env_test') }
  let(:guard)  { network_guard(tmpdir) }
  let(:valid_env) do
    apk = File.join(tmpdir, 'app.apk')
    File.write(apk, 'apk')
    {
      'AC_FOD_CLIENT_ID' => 'id',
      'AC_FOD_CLIENT_SECRET' => 'secret',
      'AC_FOD_CLIENT_DATACENTER' => 'ams',
      'HTTP_PROXY' => 'http://127.0.0.1:9',
      'AC_FOD_ENTITLEMENT_ID' => '7',
      'AC_FOD_RELEASE_ID' => '42',
      'AC_FOD_FRAMEWORK_TYPE' => 'Android',
      'AC_FOD_PLATFORM_TYPE' => 'Phone',
      'AC_FOD_ASSESSMENT_TYPE' => 'SingleScan',
      'AC_FOD_FILE_PATH' => apk
    }
  end

  after { FileUtils.rm_rf(tmpdir) }

  REQUIRED_ENV_KEYS.each do |key|
    { 'missing' => nil, 'empty' => '' }.each do |state, value|
      it "exits non-zero when #{key} is #{state}" do
        out, err, status = run_main(valid_env.merge(key => value), guard)
        expect(status.exitstatus).not_to eq(0)
        expect(out).to include('Authenticating...')
        expect(out).not_to include('Mobile scan submitted')
        expect(err).to match(/undefined local variable or method .dc./)
      end
    end
  end
end

# ─── Coverage Report ──────────────────────────────────────────────────────────
def print_coverage_report
  return unless defined?(Coverage) && Coverage.running?

  result = begin
    Coverage.result(stop: false, clear: false)
  rescue ArgumentError
    Coverage.result
  end

  main_path = result.keys.find { |p| p&.end_with?('main.rb') }
  return puts("\nCoverage: main.rb not found in results") unless main_path

  data      = result[main_path]
  lines     = data.each_with_index.reject { |c, _| c.nil? }
  total     = lines.size
  covered   = lines.count { |c, _| c.to_i > 0 }
  pct       = total.positive? ? (covered * 100.0 / total).round(1) : 100.0
  uncovered = lines.select { |c, _| c.to_i == 0 }.map { |_, i| i + 1 }

  color = pct == 100 ? "\e[32;1m" : pct >= 80 ? "\e[33m" : "\e[31m"
  bar_filled = (pct / 5).round
  bar = "\e[32m" + '█' * bar_filled + "\e[90m" + '░' * (20 - bar_filled) + "\e[0m"

  puts "\n\e[90m#{'═' * 72}\e[0m"
  puts '  Coverage Report'
  puts "\e[90m#{'─' * 72}\e[0m"
  puts "  main.rb  #{bar}  #{color}#{pct}%\e[0m  (#{covered}/#{total} lines)"
  if uncovered.any? && uncovered.size <= 20
    puts "  Uncovered lines: \e[90m#{uncovered.join(', ')}\e[0m"
  elsif uncovered.any?
    puts "  Uncovered lines: \e[90m#{uncovered.first(15).join(', ')} … (+#{uncovered.size - 15} more)\e[0m"
  end
  puts "\e[90m#{'═' * 72}\e[0m"
end

# ─── Runner ───────────────────────────────────────────────────────────────────
if __FILE__ == $PROGRAM_NAME
  RSpec.configure do |config|
    config.add_formatter ReadableFormatter
    config.color        = true
    config.order        = :defined
  end

  exit_code = RSpec::Core::Runner.run(['--order', 'defined'])
  print_coverage_report
  exit exit_code
end
