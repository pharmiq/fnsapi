# frozen_string_literal: true

require 'socket'
require 'tempfile'

# A real TLS server with a certificate of a CA that the system does not know
RSpec.describe Fnsapi::BaseService, 'TLS verification' do
  let(:ca_key) { OpenSSL::PKey::RSA.new(2048) }
  let(:ca) { certificate('/CN=Test CA', ca_key) }
  let(:server_key) { OpenSSL::PKey::RSA.new(2048) }
  let(:server_certificate) { certificate('/CN=localhost', server_key, issuer: ca, host: 'DNS:localhost') }
  let(:ca_file) { Tempfile.new(['ca', '.pem']).tap { |file| file.write(ca.to_pem) && file.flush } }
  let(:config) { Fnsapi.configuration }
  let(:service) { Class.new(described_class) { def uri; '/service?wsdl'; end }.new }

  around do |example|
    previous = [config.fns_host, config.fns_port, config.ssl_ca_cert_file]
    with_server do |port|
      config.fns_host = 'https://localhost'
      config.fns_port = port
      example.run
    end
  ensure
    config.fns_host, config.fns_port, config.ssl_ca_cert_file = previous
  end

  def request
    service.client.operations
  end

  it 'trusts the certificate of the file' do
    config.ssl_ca_cert_file = ca_file.path

    expect(request).to eq([:get_message])
  end

  it 'keeps the system certificates next to the file' do
    config.ssl_ca_cert_file = ca_file.path
    allow_any_instance_of(OpenSSL::X509::Store).to receive(:set_default_paths).and_wrap_original do |original|
      @system_certificates = true
      original.call
    end
    request

    expect(@system_certificates).to be(true)
  end

  it 'fails the request when the file is missing' do
    config.ssl_ca_cert_file = '/no/such/file.pem'

    expect { request }.to raise_error(HTTPI::SSLError, /SSL_CTX_load_verify_locations/)
  end

  [nil, ''].each do |file|
    it "does not trust the server when the file is #{file.inspect}" do
      config.ssl_ca_cert_file = file

      expect { request }.to raise_error(/certificate verify failed/)
    end
  end

  it 'does not trust the certificate in other connections of the process' do
    config.ssl_ca_cert_file = ca_file.path
    request

    http = Net::HTTP.new('localhost', config.fns_port)
    http.use_ssl = true
    expect { http.get('/') }.to raise_error(OpenSSL::SSL::SSLError, /certificate verify failed/)
  end

  context 'with a certificate of another host' do
    let(:server_certificate) { certificate('/CN=other', server_key, issuer: ca, host: 'DNS:other.example') }

    it 'does not trust the server' do
      config.ssl_ca_cert_file = ca_file.path

      expect { request }.to raise_error(/hostname|certificate verify failed/i)
    end
  end

  def certificate(subject, key, issuer: nil, host: nil)
    OpenSSL::X509::Certificate.new.tap do |cert|
      cert.version = 2
      cert.serial = rand(1..2**32)
      cert.subject = OpenSSL::X509::Name.parse(subject)
      cert.issuer = issuer ? issuer.subject : cert.subject
      cert.public_key = key.public_key
      cert.not_before = Time.now - 60
      cert.not_after = Time.now + 3600
      factory = OpenSSL::X509::ExtensionFactory.new(issuer || cert, cert)
      cert.add_extension(factory.create_extension('basicConstraints', issuer ? 'CA:FALSE' : 'CA:TRUE', true))
      cert.add_extension(factory.create_extension('subjectAltName', host)) if host
      cert.sign(issuer ? ca_key : key, OpenSSL::Digest.new('SHA256'))
    end
  end

  def with_server
    context = OpenSSL::SSL::SSLContext.new
    context.cert = server_certificate
    context.key = server_key
    tcp = TCPServer.new('localhost', 0)
    server = OpenSSL::SSL::SSLServer.new(tcp, context)
    thread = Thread.new { serve(server) }
    yield tcp.addr[1]
  ensure
    thread&.kill
    tcp&.close
  end

  def serve(server)
    loop do
      socket = server.accept
      nil until socket.gets.to_s.strip.empty?
      socket.write("HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: #{wsdl.bytesize}\r\nConnection: close\r\n\r\n#{wsdl}")
      socket.close
    rescue OpenSSL::SSL::SSLError
      next
    end
  end

  def wsdl
    @wsdl ||= <<~XML
      <?xml version="1.0"?>
      <definitions xmlns="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" xmlns:t="urn:t" targetNamespace="urn:t">
        <portType name="P"><operation name="GetMessage"/></portType>
        <binding name="B" type="t:P"><soap:binding transport="http://schemas.xmlsoap.org/soap/http"/>
          <operation name="GetMessage"><soap:operation soapAction="urn:GetMessage"/></operation></binding>
      </definitions>
    XML
  end
end
