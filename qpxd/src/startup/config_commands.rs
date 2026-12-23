use crate::cli::{ExplainFormat, InitTemplate, MatchConfigRequest, SchemaFormat};
use anyhow::Result;
use qpx_core::config::load_configs;
use std::path::PathBuf;
use std::sync::Arc;

pub(crate) fn init_template_yaml(template: InitTemplate) -> &'static str {
    match template {
        InitTemplate::ReverseBasic => include_str!("../../config-templates/reverse-basic.yaml"),
        InitTemplate::ForwardEgress => include_str!("../../config-templates/forward-egress.yaml"),
        InitTemplate::TransparentLinux => {
            include_str!("../../config-templates/transparent-linux.yaml")
        }
        InitTemplate::IpcGateway => include_str!("../../config-templates/ipc-gateway.yaml"),
        InitTemplate::DecisionService => {
            include_str!("../../config-templates/decision-service.yaml")
        }
    }
}

pub(crate) fn print_config_schema(format: SchemaFormat) -> Result<()> {
    let schema = qpx_core::config::input_schema_value();
    match format {
        SchemaFormat::Json => println!("{}", serde_json::to_string_pretty(&schema)?),
        SchemaFormat::Yaml => println!("{}", serde_yaml::to_string(&schema)?),
    }
    Ok(())
}

pub(crate) fn explain_config(
    config_paths: Vec<PathBuf>,
    format: ExplainFormat,
    edge_filter: Option<String>,
    route_filter: Option<String>,
    http_module_registry: Arc<crate::http::modules::HttpModuleRegistry>,
) -> Result<()> {
    let config = load_configs(&config_paths)?;
    let plan = crate::runtime::RuntimeState::compile_plan_with_http_module_registry(
        config,
        http_module_registry,
    )?;
    if crate::cli_render::explain_plan_match_count(
        &plan,
        edge_filter.as_deref(),
        route_filter.as_deref(),
    ) == 0
    {
        anyhow::bail!("no explain target matched the requested edge/route filter");
    }
    match format {
        ExplainFormat::Text => {
            let rendered = crate::cli_render::render_explain_plan(
                &plan,
                edge_filter.as_deref(),
                route_filter.as_deref(),
            );
            print!("{rendered}");
        }
        ExplainFormat::Json => {
            let rendered = crate::cli_render::render_explain_plan_json(
                &plan,
                edge_filter.as_deref(),
                route_filter.as_deref(),
            )?;
            println!("{rendered}");
        }
    }
    Ok(())
}

pub(crate) fn match_config(
    config_paths: Vec<PathBuf>,
    request: MatchConfigRequest,
    http_module_registry: Arc<crate::http::modules::HttpModuleRegistry>,
) -> Result<()> {
    let config = load_configs(&config_paths)?;
    let plan = crate::runtime::RuntimeState::compile_plan_with_http_module_registry(
        config,
        http_module_registry,
    )?;
    print!(
        "{}",
        crate::cli_render::render_match_plan(
            &plan,
            crate::cli_render::MatchPlanRequest {
                edge: &request.edge,
                tls: request.tls,
                ctx: qpx_core::rules::RuleMatchContext {
                    src_ip: request.src_ip,
                    dst_port: request.dst_port,
                    sni: request.sni.as_deref(),
                    host: request.host.as_deref(),
                    method: request.method.as_deref(),
                    path: request.path.as_deref(),
                    ..Default::default()
                },
            },
        )?
    );
    Ok(())
}
