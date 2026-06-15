i want to use the repo design of https://github.com/adrianmikula/WPSlowPluginScanner as a template for the plugin, and i want to pay special attention to the strict requirements to be approved and listed on the official Wordpress.org free plugin  list.  The most challenging requirements I found were 

1. that the plugin must not even have any hints of 'monetisation' or 'gated/limited premium functionality' even if it is not evident from the UI and is deeply embedded in the code (e.g. via API design or data structures, unused fields/variables, config toggles, env vars, etc).  
2. The code can't have any hints of telemetry/data collection, though legitimate API usage to provide a feature/service is okay.

The plugin submissions are checked by a very paranoid AI which complains about the slightest monetisation or telemetry code smells.  
 
So I need to build the plugin from the ground up with dual, parallel code versions so the free version  meets the official  requirements, while the premium version has all functionality, monetisation, and telemetry built in. Basic utils can be shared via a common library, but the split needs to be very strict to avoid a long review/resubmission process.

Before even writing the plugin code, we should begin by creating a claude skill which will define exactly how to build and successfully monetise a freemium wordpress plugin with dual outputs that meets the strict criteria of the official AI reviewer





