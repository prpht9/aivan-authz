# frozen_string_literal: true

require "yaml"

# The gate's manifest, rendered twice without a cluster.
#
# plan-tenancy §1 makes the live render the regression bar: `rake deploy` with no
# env must render exactly the objects it renders today. §5 then gives the same
# file three placeholders so an instance namespace can have a gate of its own.
# This task holds both halves: the live render says nothing moved, and an
# instance render says every namespace, both host occurrences and the Postgres
# egress peer followed the values.
#
#   rake render:check
#
# No kubectl, no cluster, no Secret. The render is AuthzDeploy.rendered_manifest,
# so this is the exact text deploy:apply pipes to `kubectl apply`.
module RenderCheck
  module_function

  # Rendering with the shell's values taken out first: a developer who exported
  # AIVAN_NS would otherwise be checking their shell, not the default.
  def rendered(values)
    saved = AuthzDeploy::PLACEHOLDERS.keys.to_h { |key| [key, ENV[key]] }
    AuthzDeploy::PLACEHOLDERS.each_key { |key| ENV.delete(key) }
    ENV.update(values)
    AuthzDeploy.rendered_manifest
  ensure
    saved.each { |key, value| value.nil? ? ENV.delete(key) : ENV[key] = value }
  end

  def docs(text)
    YAML.load_stream(text).compact
  end

  def policy(doc)
    YAML.safe_load(doc.dig("data", "policy.yaml"))
  end

  # The Deployment's literal env, name -> value. The valueFrom entries are the
  # Secret references and are not part of what this check compares.
  def env(doc)
    doc.dig("spec", "template", "spec", "containers", 0, "env")
       .select { |entry| entry.key?("value") }
       .to_h { |entry| [entry["name"], entry["value"]] }
  end

  def expect(condition, message)
    abort "render:check: #{message}" unless condition
  end

  # The 5432 egress peer's namespace, which is the one that moves between the
  # live install and an instance.
  def egress_peer(doc)
    rules = Array(doc.dig("spec", "egress"))
    ports = rules.find do |rule|
      Array(rule["ports"]).any? { |port| port["port"] == 5432 }
    end
    ports&.dig("to", 0, "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name")
  end
end

namespace :render do
  desc "Render deploy/k8s.yaml for live and for an instance, and assert both (no cluster)"
  task :check do
    live = RenderCheck.rendered({})

    RenderCheck.expect(!live.include?("${"), "the live render still contains a ${ placeholder")
    live_docs = RenderCheck.docs(live)
    live_policy = live_docs.find { |d| d.dig("metadata", "name") == "aivan-authz-policy" }
    live_deploy = live_docs.find { |d| d["kind"] == "Deployment" }

    RenderCheck.expect(live_docs.map { |d| d.dig("metadata", "namespace") }.uniq == ["hermes-agent"],
                       "the live render does not name hermes-agent on every object")
    RenderCheck.expect(RenderCheck.policy(live_policy).fetch("hosts").keys == ["aivan-hud.home.arpa"],
                       "the live policy does not gate aivan-hud.home.arpa alone")
    RenderCheck.expect(RenderCheck.env(live_deploy)["AIVAN_HOSTS"] == "aivan-hud.home.arpa",
                       "the live AIVAN_HOSTS is not aivan-hud.home.arpa")
    puts "live      #{live_docs.length} objects, hermes-agent, aivan-hud.home.arpa, no placeholders"

    instance = RenderCheck.rendered(
      "AIVAN_NS" => "aivan-dev01", "HUD_HOST" => "hud.dev01.home.arpa", "DB_NS" => "aivan-dev01"
    )

    RenderCheck.expect(!instance.include?("${"), "the instance render still contains a ${ placeholder")
    instance_docs = RenderCheck.docs(instance)
    instance_policy = instance_docs.find { |d| d.dig("metadata", "name") == "aivan-authz-policy" }
    instance_deploy = instance_docs.find { |d| d["kind"] == "Deployment" }

    RenderCheck.expect(instance_docs.map { |d| d.dig("metadata", "namespace") }.uniq == ["aivan-dev01"],
                       "the instance render does not name aivan-dev01 on every object")
    RenderCheck.expect(RenderCheck.policy(instance_policy).fetch("hosts").keys == ["hud.dev01.home.arpa"],
                       "the instance policy does not gate hud.dev01.home.arpa alone")
    RenderCheck.expect(RenderCheck.env(instance_deploy)["AIVAN_HOSTS"] == "hud.dev01.home.arpa",
                       "the instance AIVAN_HOSTS is not hud.dev01.home.arpa")
    RenderCheck.expect(instance_docs.map { |d| RenderCheck.egress_peer(d) }.compact == ["aivan-dev01"],
                       "the instance Postgres egress peer is not aivan-dev01")
    puts "instance  #{instance_docs.length} objects, aivan-dev01, hud.dev01.home.arpa, peer aivan-dev01"

    RenderCheck.expect(live_docs.length == instance_docs.length,
                       "the two renders have #{live_docs.length} and #{instance_docs.length} objects")
    RenderCheck.expect(live_docs.map { |d| d["kind"] } == instance_docs.map { |d| d["kind"] },
                       "the two renders are not the same objects in the same order")
    puts "both      #{live_docs.length} objects, same kinds and order"
  end
end
