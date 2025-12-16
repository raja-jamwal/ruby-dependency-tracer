# typed: false
# frozen_string_literal: true
# Ruby Dependency Tracer
# Analyzes Ruby files and traces all their dependencies using AST parsing.
#
# Usage:
#   ruby scripts/ruby_dependency_tracer.rb file1.rb file2.rb -o output.txt
#   ruby scripts/ruby_dependency_tracer.rb file1.rb --max-depth 2 -o output.txt
#
# Options:
#   -o, --output FILE       Output file (default: stdout)
#   -d, --max-depth N       Maximum BFS depth (default: unlimited)
#   -v, --verbose           Show what's being traced
#   -p, --pack PACK         Limit to specific pack(s) (can be used multiple times)
#   -r, --root PATH         Project root path (default: current directory)
#
# The script will:
# 1. Parse the input files using the `parser` gem
# 2. Extract all constant references (classes, modules, method calls)
# 3. Map those constants to file paths using Rails/packs conventions
# 4. Use BFS to traverse dependencies (shared deps processed only once)
# 5. Output a directory tree and file contents

require 'parser/current'
require 'optparse'

class RubyDependencyTracer
  # Standard library and gem constants we should skip
  STDLIB_CONSTANTS = Set.new(%w[
    Object String Integer Float Array Hash Set Symbol Regexp Range
    Time Date DateTime File Dir IO Kernel Module Class Method Proc
    Struct OpenStruct Enumerable Comparable Marshal JSON YAML CSV
    Net HTTP HTTPS URI Socket TCPSocket UDPSocket Timeout
    Logger StringIO Pathname Tempfile FileUtils Etc ENV ARGV
    StandardError RuntimeError ArgumentError TypeError NameError NoMethodError
    KeyError IndexError StopIteration LoadError NotImplementedError
    SystemCallError SystemExit SignalException Interrupt IOError EOFError
    Thread Mutex Monitor ConditionVariable Queue SizedQueue ThreadGroup
    Fiber Ractor ObjectSpace GC TracePoint Binding UnboundMethod
    Process Signal Encoding Gem Bundler RubyVM
    BigDecimal Rational Complex Numeric TrueClass FalseClass NilClass
    T Sorbet
    Rails ActiveSupport ActiveRecord ActionController ActionView ActionMailer
    ActiveJob ApplicationRecord ApplicationController ApplicationJob
    Mongoid BSON Sidekiq NewRelic Sentry Chewy Elasticsearch HTTParty Faraday
    Aws S3 Redis Resque Rack Devise Warden OmniAuth Doorkeeper
    RSpec FactoryBot VCR WebMock Timecop Capybara Selenium
    Apollo
    AbstractZpSidekiqWorker
    SimpleEnum
    Pundit
    I18n
    Nokogiri
    RestClient
    OpenSSL
    Base64
    Digest
    SecureRandom
    Zlib
    ERB
    CGI
    Psych
    Oj
    MultiJson
    Concurrent
    Dry
    ROM
    Sequel
    DataMapper
    Builder
    Haml
    Slim
    Liquid
    Mustache
    Prawn
    Roo
    Rubyzip
    Zip
    MiniMagick
    CarrierWave
    Paperclip
    Shrine
    ActiveStorage
    Sprockets
    Webpacker
    Turbo
    Stimulus
    Hotwire
  ]).freeze

  # Additional patterns to skip
  SKIP_PATTERNS = [
    /^[A-Z]$/,           # Single letters (T, M, etc.)
    /^[A-Z][a-z]?$/,     # Two letter constants
    /Error$/,            # Error classes
    /Exception$/,        # Exception classes
  ].freeze

  # Directories to search for application code
  AUTOLOAD_PATHS = [
    'app/models',
    'app/services',
    'app/workers',
    'app/controllers',
    'app/lib',
    'app/helpers',
    'lib',
    'platform'
  ].freeze

  attr_reader :root_path, :visited_files, :file_contents, :constant_to_file_cache, :options, :depth_map

  def initialize(root_path, options = {})
    @root_path = File.expand_path(root_path)
    @options = options
    @visited_files = Set.new
    @file_contents = {}
    @constant_to_file_cache = {}
    @depth_map = {}  # Track depth of each file
    @all_ruby_files = nil
    @unresolved_constants = Set.new
    build_constant_to_file_map
  end

  # Main entry point - traces dependencies for given files using BFS
  def trace(input_files)
    queue = []
    
    # Normalize and add input files to queue
    input_files.each do |file|
      absolute_path = File.expand_path(file, root_path)
      if File.exist?(absolute_path) && absolute_path.end_with?('.rb')
        queue << { file: absolute_path, depth: 0 }
      else
        warn "Warning: File not found or not a Ruby file: #{file}"
      end
    end

    max_depth = options[:max_depth]

    # BFS traversal
    while queue.any?
      item = queue.shift
      current_file = item[:file]
      current_depth = item[:depth]
      
      next if visited_files.include?(current_file)
      
      # Check depth limit
      if max_depth && current_depth > max_depth
        log "Skipping #{relative_path(current_file)} (depth #{current_depth} > max #{max_depth})"
        next
      end
      
      visited_files << current_file
      depth_map[current_file] = current_depth
      
      log "Processing [depth=#{current_depth}]: #{relative_path(current_file)}"
      
      begin
        content = File.read(current_file, encoding: 'UTF-8')
        file_contents[current_file] = content
        
        # Parse and extract dependencies
        dependencies = extract_dependencies(content, current_file)
        
        log "  Found #{dependencies.size} dependencies"
        
        # Resolve dependencies to file paths and add to queue
        dependencies.each do |dep|
          resolved_files = resolve_dependency(dep, current_file)
          resolved_files.each do |resolved_file|
            unless visited_files.include?(resolved_file)
              # Check pack filter
              if should_include_file?(resolved_file)
                queue << { file: resolved_file, depth: current_depth + 1 }
                log "  -> Queued: #{relative_path(resolved_file)}"
              else
                log "  -> Filtered out: #{relative_path(resolved_file)}"
              end
            end
          end
        end
      rescue Parser::SyntaxError => e
        warn "Warning: Syntax error in #{current_file}: #{e.message}"
      rescue => e
        warn "Warning: Error processing #{current_file}: #{e.message}"
      end
    end

    if options[:verbose] && @unresolved_constants.any?
      warn "\nUnresolved constants (first 20):"
      @unresolved_constants.to_a.first(20).each { |c| warn "  - #{c}" }
    end

    self
  end

  # Generate output in the requested format
  def generate_output
    output = []
    
    # Build directory tree
    output << build_directory_tree
    output << ""
    
    # Add file contents
    sorted_files = file_contents.keys.sort
    sorted_files.each do |file|
      rel_path = relative_path(file)
      output << "<file path=\"#{rel_path}\">"
      output << file_contents[file]
      output << "</file>"
      output << ""
    end
    
    output.join("\n")
  end

  private

  def log(msg)
    warn msg if options[:verbose]
  end

  def relative_path(file)
    file.sub("#{root_path}/", '')
  end

  def should_include_file?(file)
    return true unless options[:packs]&.any?
    
    rel_path = relative_path(file)
    
    # Always include root-level files
    return true unless rel_path.start_with?('packs/')
    
    # Check if file is in one of the allowed packs
    options[:packs].any? do |pack|
      rel_path.start_with?("packs/#{pack}/")
    end
  end

  # Build a map of constant names to file paths
  def build_constant_to_file_map
    all_ruby_files.each do |file|
      relative = relative_path(file)
      
      # Skip spec files, config, db-migration-files, etc.
      next if relative.start_with?('spec/', 'config/', 'db-migration-files/', 'sorbet/', 'vendor/', 'cypress/')
      
      constant_name = file_path_to_constant(relative)
      if constant_name
        @constant_to_file_cache[constant_name] ||= []
        @constant_to_file_cache[constant_name] << file
      end
    end
    
    log "Built constant cache with #{@constant_to_file_cache.size} entries"
  end

  # Convert a file path to a Ruby constant name
  def file_path_to_constant(relative_path)
    path = relative_path.sub(/\.rb$/, '')
    
    if path.start_with?('packs/')
      parts = path.split('/')
      if parts.length > 3
        if parts[2] == 'app' && parts.length > 4
          relevant_parts = parts[4..]
        elsif parts[2] == 'lib'
          relevant_parts = parts[3..]
        else
          relevant_parts = parts[3..]
        end
        return camelize_path(relevant_parts.join('/')) if relevant_parts&.any?
      end
    else
      AUTOLOAD_PATHS.each do |autoload_path|
        if path.start_with?(autoload_path + '/')
          relevant_path = path.sub("#{autoload_path}/", '')
          return camelize_path(relevant_path)
        end
      end
    end
    
    nil
  end

  def camelize_path(path)
    path.split('/').map { |segment| camelize(segment) }.join('::')
  end

  def camelize(str)
    str.split('_').map(&:capitalize).join
  end

  def all_ruby_files
    @all_ruby_files ||= begin
      files = []
      
      AUTOLOAD_PATHS.each do |path|
        full_path = File.join(root_path, path)
        if Dir.exist?(full_path)
          files.concat(Dir.glob(File.join(full_path, '**', '*.rb')))
        end
      end
      
      packs_dir = File.join(root_path, 'packs')
      if Dir.exist?(packs_dir)
        Dir.glob(File.join(packs_dir, '*')).each do |pack_dir|
          next unless File.directory?(pack_dir)
          
          AUTOLOAD_PATHS.each do |path|
            full_path = File.join(pack_dir, path)
            if Dir.exist?(full_path)
              files.concat(Dir.glob(File.join(full_path, '**', '*.rb')))
            end
          end
        end
      end
      
      files.uniq
    end
  end

  def extract_dependencies(source, file_path)
    dependencies = Set.new
    
    begin
      buffer = Parser::Source::Buffer.new(file_path, source: source.encode('UTF-8'))
      parser = Parser::CurrentRuby.new
      ast = parser.parse(buffer)
      
      return dependencies unless ast
      
      collect_constants(ast, dependencies)
      collect_requires(ast, dependencies, file_path)
    rescue => e
      warn "Warning: Failed to parse #{file_path}: #{e.message}"
    end
    
    dependencies
  end

  def collect_constants(node, dependencies, current_namespace = [])
    return unless node.is_a?(Parser::AST::Node)
    
    case node.type
    when :const
      const_name = extract_const_name(node)
      if const_name && !skip_constant?(const_name)
        dependencies << { type: :constant, name: const_name }
      end
      
    when :class, :module
      if node.children[0].is_a?(Parser::AST::Node) && node.children[0].type == :const
        namespace_const = extract_const_name(node.children[0])
        new_namespace = current_namespace + [namespace_const] if namespace_const
      end
      
      # Check superclass for class definitions
      if node.type == :class && node.children[1]
        collect_constants(node.children[1], dependencies, current_namespace)
      end
      
      node.children.each do |child|
        collect_constants(child, dependencies, new_namespace || current_namespace)
      end
      return
      
    when :send
      receiver, method_name, *args = node.children
      
      if receiver.nil? && %i[include extend prepend].include?(method_name)
        args.each do |arg|
          if arg.is_a?(Parser::AST::Node) && arg.type == :const
            const_name = extract_const_name(arg)
            if const_name && !skip_constant?(const_name)
              dependencies << { type: :mixin, name: const_name }
            end
          end
        end
      end
    end
    
    node.children.each do |child|
      collect_constants(child, dependencies, current_namespace)
    end
  end

  def extract_const_name(node)
    return nil unless node.is_a?(Parser::AST::Node) && node.type == :const
    
    parts = []
    current = node
    
    while current.is_a?(Parser::AST::Node) && current.type == :const
      parts.unshift(current.children[1].to_s)
      current = current.children[0]
    end
    
    if current.is_a?(Parser::AST::Node) && current.type == :cbase
      parts.join('::')
    elsif current.nil?
      parts.join('::')
    else
      nil
    end
  end

  def collect_requires(node, dependencies, file_path)
    return unless node.is_a?(Parser::AST::Node)
    
    if node.type == :send
      receiver, method_name, *args = node.children
      
      if receiver.nil? && method_name == :require_relative && args[0]&.type == :str
        relative_path = args[0].children[0]
        dependencies << { type: :require_relative, path: relative_path, from: file_path }
      elsif receiver.nil? && method_name == :require && args[0]&.type == :str
        require_path = args[0].children[0]
        dependencies << { type: :require, path: require_path } if application_require?(require_path)
      end
    end
    
    node.children.each do |child|
      collect_requires(child, dependencies, file_path)
    end
  end

  def application_require?(path)
    return false if path.include?('/')
    return false if %w[json yaml csv uri etc pathname fileutils date time base64 digest securerandom cgi erb zlib psych oj].include?(path)
    true
  end

  def resolve_dependency(dep, from_file)
    case dep[:type]
    when :require_relative
      resolve_require_relative(dep[:path], dep[:from])
    when :require
      resolve_require(dep[:path])
    when :constant, :mixin
      resolve_constant(dep[:name])
    else
      []
    end
  end

  def resolve_require_relative(relative_path, from_file)
    base_dir = File.dirname(from_file)
    target = File.expand_path("#{relative_path}.rb", base_dir)
    
    if File.exist?(target) && target.start_with?(root_path)
      [target]
    else
      []
    end
  end

  def resolve_require(require_path)
    AUTOLOAD_PATHS.each do |autoload_path|
      full_path = File.join(root_path, autoload_path, "#{require_path}.rb")
      return [full_path] if File.exist?(full_path)
    end
    
    packs_dir = File.join(root_path, 'packs')
    if Dir.exist?(packs_dir)
      Dir.glob(File.join(packs_dir, '*')).each do |pack_dir|
        next unless File.directory?(pack_dir)
        
        AUTOLOAD_PATHS.each do |path|
          full_path = File.join(pack_dir, path, "#{require_path}.rb")
          return [full_path] if File.exist?(full_path)
        end
      end
    end
    
    []
  end

  def resolve_constant(const_name)
    return [] if const_name.nil? || const_name.empty?
    return [] if skip_constant?(const_name)
    
    # Try exact match first
    if @constant_to_file_cache[const_name]
      files = @constant_to_file_cache[const_name].select { |f| File.exist?(f) }
      return files if files.any?
    end
    
    # Try the full nested path (EsSearcher::Utils::LocationFilterUtils -> look for that exact path)
    parts = const_name.split('::')
    
    # For nested constants, try progressively from the full path
    # This ensures we find EsSearcher::Utils::LocationFilterUtils before just LocationFilterUtils
    (0...parts.length).each do |start_idx|
      partial_name = parts[start_idx..].join('::')
      if @constant_to_file_cache[partial_name]
        files = @constant_to_file_cache[partial_name].select { |f| File.exist?(f) }
        return files.first(1) if files.any?  # Only return first match to avoid explosion
      end
    end
    
    # Try to find by file name pattern - only return first match
    snake_case_name = parts.map { |p| underscore(p) }.join('/')
    all_ruby_files.each do |file|
      relative = relative_path(file)
      if relative.end_with?("#{snake_case_name}.rb")
        return [file]
      end
    end
    
    @unresolved_constants << const_name
    []
  end

  def skip_constant?(const_name)
    return true if const_name.nil? || const_name.empty?
    
    # Check patterns
    SKIP_PATTERNS.any? { |pattern| const_name.match?(pattern) }
    
    first_part = const_name.split('::').first
    return true if STDLIB_CONSTANTS.include?(first_part)
    
    # Skip Sorbet type expressions
    return true if const_name.start_with?('T::')
    
    # Skip common Rails/gem patterns
    return true if const_name.end_with?('Helper', 'Helpers')
    
    false
  end

  def underscore(str)
    str.gsub(/::/, '/')
       .gsub(/([A-Z]+)([A-Z][a-z])/, '\1_\2')
       .gsub(/([a-z\d])([A-Z])/, '\1_\2')
       .tr('-', '_')
       .downcase
  end

  def build_directory_tree
    relative_paths = file_contents.keys.map { |f| relative_path(f) }.sort
    
    tree = {}
    relative_paths.each do |path|
      parts = path.split('/')
      current = tree
      parts.each_with_index do |part, idx|
        if idx == parts.length - 1
          current[part] = :file
        else
          current[part] ||= {}
          current = current[part]
        end
      end
    end
    
    lines = ["leadgenie/"]
    render_tree(tree, lines, "")
    lines.join("\n")
  end

  def render_tree(node, lines, prefix, is_last: true)
    entries = node.keys.sort_by { |k| [node[k] == :file ? 1 : 0, k] }
    
    entries.each_with_index do |key, idx|
      is_last_entry = idx == entries.length - 1
      connector = is_last_entry ? "└── " : "├── "
      lines << "#{prefix}#{connector}#{key}"
      
      if node[key].is_a?(Hash)
        new_prefix = prefix + (is_last_entry ? "    " : "│   ")
        render_tree(node[key], lines, new_prefix, is_last: is_last_entry)
      end
    end
  end
end

# Main execution
if __FILE__ == $PROGRAM_NAME
  options = {
    output: nil,
    max_depth: nil,
    verbose: false,
    packs: []
  }
  
  parser = OptionParser.new do |opts|
    opts.banner = "Usage: #{$PROGRAM_NAME} [options] file1.rb file2.rb ..."
    
    opts.on("-o", "--output FILE", "Output file (default: stdout)") do |file|
      options[:output] = file
    end
    
    opts.on("-d", "--max-depth N", Integer, "Maximum BFS depth (default: unlimited)") do |depth|
      options[:max_depth] = depth
    end
    
    opts.on("-v", "--verbose", "Show what's being traced") do
      options[:verbose] = true
    end
    
    opts.on("-p", "--pack PACK", "Limit to specific pack (can be used multiple times)") do |pack|
      options[:packs] << pack
    end
    
    opts.on("-r", "--root PATH", "Project root path (default: current directory)") do |path|
      options[:root] = path
    end
    
    opts.on("-h", "--help", "Show this help") do
      puts opts
      exit
    end
  end
  
  parser.parse!
  
  if ARGV.empty?
    puts parser
    exit 1
  end
  
  root_path = options[:root] || Dir.pwd
  tracer = RubyDependencyTracer.new(root_path, options)
  tracer.trace(ARGV)
  
  output = tracer.generate_output
  
  if options[:output]
    File.write(options[:output], output)
    puts "Output written to #{options[:output]}"
    puts "Traced #{tracer.visited_files.size} files"
  else
    puts output
  end
end

